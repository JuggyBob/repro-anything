#![forbid(unsafe_code)]

//! Agent-session JSONL adapter for Claude-style line-delimited session records.
//!
//! This module consumes only `PreparedContent`, which has already crossed the
//! security-owned ingestion pre-pass: injection signals were scanned on the
//! original text *before* redaction, counting, fingerprinting, digestion, or
//! repro generation, and every string here is a redacted value. The adapter
//! therefore performs no injection scan, no redaction, no hashing, no wall
//! clock, no randomness, no network, no shell, and no path access.
//!
//! Frozen processing rules (`contracts/adapter-sniffing.json`,
//! `contracts/artifact-model.json`, `tests/fixtures/manifest.json`):
//!
//! - identity/deduplication: `event_id`, then `message_id`, then the `id` of a
//!   `tool_use` content block. The first occurrence wins; later duplicates are
//!   skipped with a `jsonl-duplicate-event` warning.
//! - pairing: a `tool_result` block is paired to the `tool_use` block whose
//!   `id` equals its `tool_use_id`. The result event carries the tool name,
//!   redacted input, and `paired` attribute.
//! - compaction: a record whose `event_id`/`message_id` is the `parent_id` of a
//!   `compact_summary` record is superseded and is not emitted.
//! - causal order: emitted events follow original line order; session, span,
//!   trace, parent, and tool identifiers are preserved as event attributes.
//! - malformed lines never abort the remaining records. A malformed/truncated
//!   line yields a `ParseWarning` and sets `truncated: true`; valid sibling
//!   lines still produce events and the status is `partial`.

mod events;
mod record;

use crate::{
    contracts::{
        model::{AdapterId, ParseWarning},
        status::IngestStatus,
    },
    model::{Adapter, AdapterError, AdapterResult, PreparedContent, SniffResult},
};

use events::build_events;
use record::{count_signals, parse_records};

/// Confidence recorded when at least one stable identifier is present.
pub const CONFIDENT_MATCH: f64 = 0.9;
/// Confidence recorded for JSONL-shaped content without stable identifiers.
/// It sits below the frozen `0.6` threshold so the pipeline returns
/// `ingested_unparsed` rather than `UNSUPPORTED`.
pub const WEAK_MATCH: f64 = 0.35;
/// Frozen adapter identifier exposed for callers that need the constant.
pub const JSONL_ADAPTER_ID: AdapterId = AdapterId::AgentSessionJsonl;

/// Concrete adapter for agent-session JSONL artifacts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentSessionJsonlAdapter;

/// Short alias retained for callers that use the `agent-jsonl` role name.
pub type AgentJsonlAdapter = AgentSessionJsonlAdapter;

impl AgentSessionJsonlAdapter {
    /// Constructs the stateless adapter.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Adapter for AgentSessionJsonlAdapter {
    fn id(&self) -> AdapterId {
        AdapterId::AgentSessionJsonl
    }

    fn sniff(&self, content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        let Some(text) = content.as_text() else {
            return SniffResult::no_match(Vec::new());
        };
        let (objects, identifiers) = count_signals(text);
        if objects == 0 {
            return SniffResult::no_match(Vec::new());
        }
        if identifiers == 0 {
            return SniffResult::new(
                WEAK_MATCH,
                vec![jsonl_warning("jsonl-no-stable-identity", 0, None)],
            );
        }
        SniffResult::new(CONFIDENT_MATCH, Vec::new())
    }

    fn parse(&self, content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        let Some(text) = content.as_text() else {
            return AdapterResult::new(
                IngestStatus::IngestedUnparsed,
                Vec::new(),
                vec![ParseWarning {
                    code: "jsonl-non-text-content".to_owned(),
                    message: "Agent session JSONL requires text content.".to_owned(),
                    limit: None,
                }],
                true,
            );
        };

        let parsed = parse_records(text);
        let (events, mut build_warnings) = build_events(&parsed.records);
        let mut warnings = parsed.warnings;
        warnings.append(&mut build_warnings);

        let status = if parsed.records.is_empty() {
            IngestStatus::IngestedUnparsed
        } else if parsed.invalid_lines > 0 || parsed.missing_identity_lines > 0 {
            IngestStatus::Partial
        } else {
            IngestStatus::Parsed
        };

        AdapterResult::new(status, events, warnings, parsed.truncated)
    }
}

/// Deterministic, artifact-text-free warning construction.
pub(crate) fn jsonl_warning(code: &str, line: usize, limit: Option<u64>) -> ParseWarning {
    let message = match (code, line) {
        ("jsonl-invalid-line", number) => {
            format!("Line {number} is not a valid JSON object and was skipped.")
        }
        ("jsonl-non-object-line", number) => {
            format!("Line {number} is valid JSON but not an object and was skipped.")
        }
        ("jsonl-line-budget-exceeded", number) => {
            format!("Line {number} exceeds the frozen line budget and was skipped.")
        }
        ("jsonl-missing-identity", number) => {
            format!("Line {number} lacks a stable event or message identifier and was skipped.")
        }
        ("jsonl-duplicate-event", number) => {
            format!("Duplicate event identity on line {number} was skipped.")
        }
        ("jsonl-no-stable-identity", _) => {
            "No stable event or message identifier was found in the artifact.".to_owned()
        }
        (_, number) => format!("Line {number} was skipped."),
    };
    ParseWarning {
        code: code.to_owned(),
        message,
        limit,
    }
}
