#![forbid(unsafe_code)]

//! Deterministic text/stdin stack adapter.
//!
//! Every value arriving here has already crossed the security-owned pre-pass:
//! `PreparedContent` can only be obtained from `ArtifactPrepass::into_parts`,
//! and `ArtifactPrepass` has no constructor that accepts raw artifact bytes.
//! The mandatory `injection_signals` are therefore recorded *before* any
//! counting, fingerprinting, digesting or repro generation, and this module
//! never performs a second redaction or injection scan. All strings below are
//! untrusted data: they are normalized into events, never executed, resolved
//! as paths, or treated as provenance.
//!
//! Sniff confidence follows `contracts/adapter-sniffing.json`: a UTF-8 text
//! stack with an exception/stack signature scores highly; UTF-8 text without
//! one is still a candidate but stays below `0.6`, which the registry maps to
//! `ingested_unparsed`. Binary and archive content are definite rejections.

use std::collections::BTreeMap;

use crate::{
    contracts::{
        digest::ANALYZE_CLOCK,
        model::{AdapterId, NormalizedEvent, ParseWarning},
        status::IngestStatus,
    },
    model::{Adapter, AdapterError, AdapterResult, PreparedContent, SniffResult},
    security::limits::{ARTIFACT_BYTES, LINE_BYTES, LimitOutcome, check_limit, limit_warning},
};

/// Frozen identifier for this adapter.
pub const TEXT_ADAPTER_ID: AdapterId = AdapterId::TextStack;

/// Confidence for UTF-8 text carrying an exception or stack signature.
pub const CONFIDENCE_SIGNATURE: f64 = 0.9;
/// Confidence for UTF-8 text without a signature: a candidate below `0.6`.
pub const CONFIDENCE_NO_SIGNATURE: f64 = 0.5;

/// Stable source label for lines that precede any recognized stack frame.
pub const DEFAULT_SOURCE: &str = "stdin";

pub const WARN_LINE_BUDGET: &str = "text-line-budget-exceeded";
pub const WARN_ARTIFACT_BUDGET: &str = "text-artifact-budget-exceeded";
pub const WARN_TRUNCATED_ARTIFACT: &str = "text-artifact-truncated";
pub const WARN_NO_SIGNATURE: &str = "text-no-exception-signature";
pub const WARN_BINARY_CONTENT: &str = "text-binary-content";

/// Stateless text-stack adapter. Construct it with [`TextAdapter::new`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextAdapter;

impl TextAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Adapter for TextAdapter {
    fn id(&self) -> AdapterId {
        TEXT_ADAPTER_ID
    }

    fn sniff(&self, content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        match content {
            PreparedContent::Text(text) => {
                if has_exception_signature(text) {
                    SniffResult::new(CONFIDENCE_SIGNATURE, Vec::new())
                } else {
                    SniffResult::new(
                        CONFIDENCE_NO_SIGNATURE,
                        vec![simple_warning(
                            WARN_NO_SIGNATURE,
                            "UTF-8 text has no exception or stack signature.",
                        )],
                    )
                }
            }
            PreparedContent::Binary(_) | PreparedContent::Archive(_) => {
                SniffResult::no_match(vec![simple_warning(
                    WARN_BINARY_CONTENT,
                    "Text adapter rejects binary and archive content.",
                )])
            }
        }
    }

    fn parse(&self, content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        let text = match content {
            PreparedContent::Text(text) => text,
            PreparedContent::Binary(_) | PreparedContent::Archive(_) => {
                return AdapterResult::new(
                    IngestStatus::BinaryAttachment,
                    Vec::new(),
                    vec![simple_warning(
                        WARN_BINARY_CONTENT,
                        "Text adapter cannot normalize binary or archive content.",
                    )],
                    false,
                );
            }
        };

        parse_redacted_text(text)
    }
}

/// True when redacted text contains a deterministic exception/stack signature.
///
/// The scan is a fixed set of literal, case-insensitive markers. It is a shape
/// check only; it never interprets the content as instructions or provenance.
#[must_use]
pub fn has_exception_signature(text: &str) -> bool {
    text.split('\n').any(is_exception_signature_line)
}

/// True when one redacted line carries an exception or stack marker.
#[must_use]
pub fn is_exception_signature_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("traceback")
        || lower.contains("stack backtrace")
        || lower.contains("panicked at")
        || lower.contains("assertionerror")
        || lower.contains("runtimeerror")
        || lower.contains("typeerror")
        || lower.contains("rangeerror")
        || lower.contains("parseerror")
        || lower.contains("exception:")
        || lower.contains("error:")
        || (lower.contains("unwrap()") && lower.contains("err"))
}

/// Deterministic severity for a redacted line. Error outranks warning, which
/// outranks informational text.
#[must_use]
pub fn severity_for_line(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if is_exception_signature_line(line) || lower.contains("failed") || lower.contains("failure") {
        "error"
    } else if lower.contains("warn") || lower.contains("deprecat") {
        "warning"
    } else {
        "info"
    }
}

/// Extracts a stable source label from a stack-frame line.
///
/// Recognizes Python `File "path", line n, in fn` frames and Rust `panicked at
/// path:line:col:` headers. The returned string is untrusted data used only as
/// an event `source`; it is never opened or resolved as a filesystem path.
#[must_use]
pub fn extract_frame_source(line: &str) -> Option<String> {
    if let Some((_, tail)) = line.split_once("File \"")
        && let Some((path, _)) = tail.split_once('"')
        && !path.is_empty()
        && line.contains(", line ")
    {
        return Some(path.to_owned());
    }

    if let Some((_, tail)) = line.split_once("panicked at ") {
        let mut path = tail.trim();
        if let Some((head, _)) = path.split_once(':') {
            path = head;
        }
        path = path.trim_end_matches(':').trim();
        if !path.is_empty() {
            return Some(path.to_owned());
        }
    }

    None
}

/// True when redacted text contains an explicit truncation marker.
#[must_use]
pub fn has_truncation_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("truncat") || lower.contains('…') || lower.ends_with("...")
}

fn parse_redacted_text(text: &str) -> Result<AdapterResult, AdapterError> {
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut truncated = false;

    // Artifact budget: 25 MiB of redacted content.
    let scoped = match check_limit(text.len() as u64, ARTIFACT_BYTES) {
        LimitOutcome::Hit { limit } => {
            truncated = true;
            warnings.push(limit_warning(WARN_ARTIFACT_BUDGET, Some(limit)));
            truncate_utf8(text, limit)
        }
        LimitOutcome::Within => text,
    };

    let mut events: Vec<NormalizedEvent> = Vec::new();
    let mut frame_source: Option<String> = None;

    for raw in scoped.split('\n') {
        let without_cr = raw.strip_suffix('\r').unwrap_or(raw);

        // Line budget: 16 KiB per normalized line.
        let capped = match check_limit(without_cr.len() as u64, LINE_BYTES) {
            LimitOutcome::Hit { limit } => {
                truncated = true;
                warnings.push(limit_warning(WARN_LINE_BUDGET, Some(limit)));
                truncate_utf8(without_cr, limit)
            }
            LimitOutcome::Within => without_cr,
        };

        let line = capped.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(source) = extract_frame_source(line) {
            frame_source = Some(source);
        }

        let severity = severity_for_line(line);
        let source = frame_source
            .clone()
            .unwrap_or_else(|| DEFAULT_SOURCE.to_owned());

        events.push(NormalizedEvent {
            timestamp: ANALYZE_CLOCK.to_owned(),
            severity: severity.to_owned(),
            message: line.to_owned(),
            source,
            trace_id: None,
            span_id: None,
            attributes: BTreeMap::new(),
        });
    }

    // An artifact that stops on an exception line, or carries an explicit
    // marker, is an incomplete stack rather than a fully normalized one.
    let ends_on_exception = events
        .last()
        .is_some_and(|event| is_exception_signature_line(&event.message));
    if ends_on_exception || has_truncation_marker(scoped) {
        truncated = true;
        warnings.push(simple_warning(
            WARN_TRUNCATED_ARTIFACT,
            "Artifact ends on an incomplete exception line or carries a truncation marker.",
        ));
    }

    let ingest_status = if truncated {
        IngestStatus::Partial
    } else if events.is_empty() || !has_exception_signature(scoped) {
        IngestStatus::IngestedUnparsed
    } else {
        IngestStatus::Parsed
    };

    AdapterResult::new(ingest_status, events, warnings, truncated)
}

/// Truncates at the largest UTF-8 character boundary not exceeding `limit`.
fn truncate_utf8(value: &str, limit: u64) -> &str {
    let mut end = (limit as usize).min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn simple_warning(code: &'static str, message: &'static str) -> ParseWarning {
    ParseWarning {
        code: code.to_owned(),
        message: message.to_owned(),
        limit: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_confidences_respect_threshold() {
        let adapter = TextAdapter::new();
        let with_signature = PreparedContent::Text(
            "Traceback (most recent call last):\nRuntimeError: synthetic failure\n".to_owned(),
        );
        let without_signature =
            PreparedContent::Text("INFO synthetic service started\n".to_owned());

        let signed = adapter
            .sniff(&with_signature)
            .expect("signed sniff must succeed");
        let plain = adapter
            .sniff(&without_signature)
            .expect("plain sniff must succeed");

        assert!(signed.matched());
        assert!(signed.confidence() >= crate::adapters::registry::MINIMUM_CONFIDENCE);
        assert!(plain.matched());
        assert!(plain.confidence() < crate::adapters::registry::MINIMUM_CONFIDENCE);
    }

    #[test]
    fn frame_source_is_extracted_from_python_and_rust_headers() {
        assert_eq!(
            extract_frame_source("  File \"synthetic/cart.py\", line 42, in calculate_total"),
            Some("synthetic/cart.py".to_owned())
        );
        assert_eq!(
            extract_frame_source("thread 'main' panicked at synthetic/src/parser.rs:88:"),
            Some("synthetic/src/parser.rs".to_owned())
        );
        assert_eq!(
            extract_frame_source("RuntimeError: synthetic failure"),
            None
        );
    }

    #[test]
    fn budgets_are_frozen() {
        assert_eq!(LINE_BYTES, 16_384);
        assert_eq!(ARTIFACT_BYTES, 26_214_400);
    }
}
