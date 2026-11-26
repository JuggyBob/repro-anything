#![forbid(unsafe_code)]

//! Sentry bare event JSON adapter.
//!
//! This module consumes only content that has already crossed the security
//! pre-pass: redaction and the injection scan run on the original artifact
//! before this adapter sees anything. The adapter never scans, redacts,
//! fingerprints, counts secrets, executes, fetches, reads paths, or consults a
//! clock. Every string it handles is untrusted, already-redacted data.
//!
//! Nested (`exception.values`) and flat (`type`/`value`/`stacktrace` at the
//! root) event forms are projected through one canonical view so that they
//! normalize to byte-identical [`NormalizedEvent`] vectors.

// Explicit paths keep submodule resolution stable both in the product tree
// and in the role-namespaced type-check harness under reports/.
#[path = "sentry/normalize.rs"]
mod normalize;
#[path = "sentry/recover.rs"]
mod recover;
#[path = "sentry/value.rs"]
mod value;

use crate::{
    contracts::model::{AdapterId, ParseWarning},
    model::{Adapter, AdapterError, AdapterResult, ArtifactPrepass, PreparedContent, SniffResult},
};

pub use normalize::normalize_event;
pub use recover::recover_partial_event;

/// Frozen adapter identifier from `contracts/adapter-sniffing.json`.
pub const SENTRY_ADAPTER_ID: AdapterId = AdapterId::SentryEventJson;

/// Frozen `emittedBytes` budget from `contracts/budgets.json`, applied to every
/// individual redacted string this adapter emits.
pub const MAX_EMITTED_VALUE_BYTES: usize = 8192;

/// Frozen `zipEntries` budget reused as the deterministic cap on events,
/// frames, and nested collections.
pub const MAX_COLLECTION_ENTRIES: usize = 500;

const CONF_JSON_OBJECT: f64 = 0.4;
const CONF_EVENT_ID: f64 = 0.3;
const CONF_EXCEPTION: f64 = 0.2;
const CONF_TIMESTAMP_LEVEL: f64 = 0.1;

/// Concrete Sentry bare event JSON adapter.
///
/// Register with `AdapterRegistry::register(SentryAdapter::new())` after the
/// module is declared by `adapter-registry`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SentryAdapter;

impl SentryAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Sniffs content whose mandatory pre-pass has already run.
    ///
    /// Taking [`ArtifactPrepass`] rather than raw text makes the required
    /// `injection_signals` a type-level prerequisite: raw artifact bytes have
    /// no constructor path into this API.
    pub fn sniff_prepass(&self, prepass: &ArtifactPrepass) -> Result<SniffResult, AdapterError> {
        let _signals = prepass.injection_signals();
        self.sniff(prepass.content())
    }

    /// Parses content whose mandatory pre-pass has already run.
    ///
    /// The pre-pass signals are read (and therefore required) before any
    /// normalization. This adapter neither re-scans nor re-redacts; the
    /// ingestion pipeline owns taint and fingerprinting.
    pub fn parse_prepass(&self, prepass: &ArtifactPrepass) -> Result<AdapterResult, AdapterError> {
        let _signals = prepass.injection_signals();
        self.parse(prepass.content())
    }
}

impl Adapter for SentryAdapter {
    fn id(&self) -> AdapterId {
        SENTRY_ADAPTER_ID
    }

    fn sniff(&self, content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        sniff(content)
    }

    fn parse(&self, content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        parse(content)
    }
}

fn sniff(content: &PreparedContent) -> Result<SniffResult, AdapterError> {
    let Some(text) = content.as_text() else {
        return SniffResult::no_match(vec![warning(
            "sentry-non-json-content",
            "Sentry adapter requires redacted JSON text, not binary or archive content.",
        )]);
    };

    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(map)) => {
            let has_event_id = map
                .get("event_id")
                .is_some_and(serde_json::Value::is_string);
            let has_exception = map
                .get("exception")
                .is_some_and(serde_json::Value::is_object)
                || (map.contains_key("type") && map.contains_key("value"));
            let has_markers = map.contains_key("timestamp") && map.contains_key("level");
            let mut confidence = CONF_JSON_OBJECT;
            if has_event_id {
                confidence += CONF_EVENT_ID;
            }
            if has_exception {
                confidence += CONF_EXCEPTION;
            }
            if has_markers {
                confidence += CONF_TIMESTAMP_LEVEL;
            }
            let mut warnings = Vec::new();
            if !(has_event_id && has_exception) {
                warnings.push(warning(
                    "sentry-weak-signal",
                    "The JSON object lacks Sentry event identifiers or an exception form.",
                ));
            }
            SniffResult::new(confidence.min(1.0), warnings)
        }
        Ok(_) => SniffResult::no_match(vec![warning(
            "sentry-non-object-root",
            "Sentry bare events require a JSON object at the root.",
        )]),
        Err(_) => {
            if looks_like_partial_object(text) {
                SniffResult::new(
                    partial_confidence(text),
                    vec![warning(
                        "sentry-incomplete-json",
                        "The JSON object is incomplete; a redacted partial event may be recovered.",
                    )],
                )
            } else {
                SniffResult::no_match(vec![warning(
                    "sentry-not-json",
                    "Content is not a Sentry bare event JSON object.",
                )])
            }
        }
    }
}

fn parse(content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
    let Some(text) = content.as_text() else {
        return AdapterResult::new(
            crate::contracts::status::IngestStatus::IngestedUnparsed,
            Vec::new(),
            vec![warning(
                "sentry-non-json-content",
                "Sentry adapter requires redacted JSON text, not binary or archive content.",
            )],
            false,
        );
    };

    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(map)) => {
            let mut context = normalize::NormalizeContext::default();
            let events = normalize::normalize_event(&map, &mut context);
            AdapterResult::new(
                crate::contracts::status::IngestStatus::Parsed,
                events,
                context.warnings,
                context.truncated,
            )
        }
        Ok(_) => AdapterResult::new(
            crate::contracts::status::IngestStatus::IngestedUnparsed,
            Vec::new(),
            vec![warning(
                "sentry-non-object-root",
                "Sentry bare events require a JSON object at the root.",
            )],
            false,
        ),
        Err(_) => {
            let incomplete = looks_like_partial_object(text);
            let recovered = recover::recover_partial_event(text);
            if recovered.is_some() || incomplete {
                AdapterResult::new(
                    crate::contracts::status::IngestStatus::Partial,
                    recovered.into_iter().collect(),
                    vec![warning(
                        "sentry-json-incomplete",
                        "The Sentry event JSON was incomplete; only a redacted partial signature was retained.",
                    )],
                    true,
                )
            } else {
                AdapterResult::new(
                    crate::contracts::status::IngestStatus::IngestedUnparsed,
                    Vec::new(),
                    vec![warning(
                        "sentry-not-json",
                        "Content is not a Sentry bare event JSON object.",
                    )],
                    false,
                )
            }
        }
    }
}

/// Pure lexical check on already-redacted text. No execution, no path use.
fn looks_like_partial_object(text: &str) -> bool {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    let markers = [
        "\"event_id\"",
        "\"exception\"",
        "\"type\"",
        "\"stacktrace\"",
    ];
    trimmed.contains('"') && markers.iter().any(|marker| trimmed.contains(marker))
}

fn partial_confidence(text: &str) -> f64 {
    let mut confidence = CONF_JSON_OBJECT;
    if text.contains("\"event_id\"") {
        confidence += CONF_EVENT_ID;
    }
    if text.contains("\"exception\"") || text.contains("\"type\"") {
        confidence += CONF_EXCEPTION;
    }
    if text.contains("\"timestamp\"") && text.contains("\"level\"") {
        confidence += CONF_TIMESTAMP_LEVEL;
    }
    confidence.min(1.0)
}

pub(crate) fn warning(code: &'static str, message: &'static str) -> ParseWarning {
    ParseWarning {
        code: code.to_owned(),
        message: message.to_owned(),
        limit: None,
    }
}

pub(crate) fn warning_limited(
    code: &'static str,
    message: &'static str,
    limit: u64,
) -> ParseWarning {
    ParseWarning {
        code: code.to_owned(),
        message: message.to_owned(),
        limit: Some(limit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_id_is_frozen() {
        assert_eq!(SentryAdapter::new().id(), AdapterId::SentryEventJson);
    }

    #[test]
    fn non_text_is_rejected_without_execution() {
        let content = PreparedContent::Binary(vec![0x7b, 0x00]);
        let sniff = sniff(&content).expect("sniff");
        assert!(!sniff.matched());
        let parsed = parse(&content).expect("parse");
        assert_eq!(
            parsed.ingest_status(),
            crate::contracts::status::IngestStatus::IngestedUnparsed
        );
        assert!(parsed.events().is_empty());
    }
}
