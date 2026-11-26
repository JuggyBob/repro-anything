use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::contracts::{
    model::{ArtifactDescriptor, NormalizedEvent},
    repro::FailureSignature,
};
use crate::repro::{
    error::ReproError,
    hash::{canonical_sha256, is_sha256_hex, truncate_utf8},
};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_EXCEPTION_TYPE_BYTES: usize = 512;
const MAX_FRAME_BYTES: usize = 16 * 1024;
const MAX_FRAMES: usize = 64;

static ANSI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").expect("static ANSI expression"));
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b")
        .expect("static UUID expression")
});
static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
        .expect("static timestamp expression")
});
static HEX_ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b0x[0-9a-f]+\b").expect("static hexadecimal expression"));
static WINDOWS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[a-z]:[\\/][^\s"']+"#).expect("static Windows path expression")
});
static POSIX_TEMP_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"/(?:tmp|var/folders|private/var/folders)/[^\s"']+"#)
        .expect("static POSIX path expression")
});
static SIGNED_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\A|[^\w])-\d+(?:\.\d+)?\b").expect("static signed number expression")
});
static UNSIGNED_NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d+(?:\.\d+)?\b").expect("static unsigned number expression"));
static WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("static whitespace expression"));

/// A caller-supplied observation from a runner. It contains no executable data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureObservation {
    pub exception_type: Option<String>,
    pub message: String,
    pub stack_frames: Vec<String>,
}

/// Signature extraction plus honest limitations discovered at the boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureExtraction {
    pub signature: FailureSignature,
    pub unknowns: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignatureHashInput<'a> {
    exception_type: Option<&'a str>,
    normalized_message: &'a str,
    stack_frames: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FailureLiteral {
    exception_type: Option<String>,
    normalized_message: String,
    stack_frames: Vec<String>,
    stable_sha256: String,
}

/// Extracts the highest-ranked failure event, retaining input order for ties.
pub fn extract_signature(
    artifact: &ArtifactDescriptor,
    events: &[NormalizedEvent],
) -> Result<SignatureExtraction, ReproError> {
    if !artifact.injection_signals.is_empty() {
        return Err(ReproError::Tainted(
            crate::contracts::session::SessionState::tainted(),
        ));
    }

    let mut selected: Option<(usize, u8)> = None;
    for (index, event) in events.iter().enumerate() {
        let score = failure_score(event);
        if selected.is_none_or(|(_, best)| score > best) {
            selected = Some((index, score));
        }
    }
    let (index, _) = selected.ok_or(ReproError::NoFailureEvent)?;
    let event = &events[index];
    let mut unknowns = Vec::new();

    let exception_type = find_exception_type(event).map(|value| {
        let bounded = truncate_utf8(value.trim(), MAX_EXCEPTION_TYPE_BYTES);
        if bounded.len() < value.trim().len() {
            unknowns.push("exception type was truncated at the repro boundary".to_owned());
        }
        bounded.to_owned()
    });
    if exception_type.is_none() {
        unknowns.push("exception type was unavailable".to_owned());
    }

    let message_source = truncate_utf8(&event.message, MAX_MESSAGE_BYTES);
    if message_source.len() < event.message.len() {
        unknowns.push("failure message was truncated at the repro boundary".to_owned());
    }

    let raw_frames = stack_frames(event);
    let mut frames = Vec::new();
    for frame in raw_frames {
        let normalized = normalize_frame(&frame);
        if normalized.is_empty() {
            continue;
        }
        if frames.len() == MAX_FRAMES {
            unknowns.push("stack frames were truncated at the repro boundary".to_owned());
            break;
        }
        let bounded = truncate_utf8(&normalized, MAX_FRAME_BYTES);
        if bounded.len() < normalized.len() {
            unknowns.push("a stack frame was truncated at the repro boundary".to_owned());
        }
        frames.push(bounded.to_owned());
    }
    if frames.is_empty() {
        unknowns.push("stack frames were unavailable".to_owned());
    }

    let observation = FailureObservation {
        exception_type,
        message: message_source.to_owned(),
        stack_frames: frames,
    };
    if observation.exception_type.is_none()
        && observation.message.trim().is_empty()
        && observation.stack_frames.is_empty()
    {
        return Err(ReproError::NoFailureEvent);
    }

    let signature = signature_from_observation(&observation)?;
    if !has_explicit_failure_marker(event) {
        unknowns.push(
            "no explicit test assertion was located; the generated test reproduces the selected failure text"
                .to_owned(),
        );
    }
    if artifact.truncated {
        unknowns
            .push("artifact ingestion was truncated; the signature may be incomplete".to_owned());
    }

    Ok(SignatureExtraction {
        signature,
        unknowns,
    })
}

/// Builds a deterministic signature from already-redacted observation data.
pub fn signature_from_observation(
    observation: &FailureObservation,
) -> Result<FailureSignature, ReproError> {
    let exception_type = observation
        .exception_type
        .as_deref()
        .map(|value| truncate_utf8(value.trim(), MAX_EXCEPTION_TYPE_BYTES).to_owned())
        .filter(|value| !value.is_empty());
    let message = normalize_message(truncate_utf8(&observation.message, MAX_MESSAGE_BYTES));
    let mut frames = Vec::new();
    for frame in observation.stack_frames.iter().take(MAX_FRAMES) {
        let normalized = normalize_frame(frame);
        if !normalized.is_empty() {
            frames.push(truncate_utf8(&normalized, MAX_FRAME_BYTES).to_owned());
        }
    }
    if exception_type.is_none() && message.is_empty() && frames.is_empty() {
        return Err(ReproError::InvalidSignature);
    }

    let hash_input = SignatureHashInput {
        exception_type: exception_type.as_deref(),
        normalized_message: &message,
        stack_frames: &frames,
    };
    let stable_sha256 = canonical_sha256(&hash_input)?;
    Ok(FailureSignature {
        exception_type,
        normalized_message: message,
        stack_frames: frames,
        stable_sha256,
    })
}

/// Compares a fresh observation with a recorded signature.
#[must_use]
pub fn match_failure(observation: &FailureObservation, expected: &FailureSignature) -> bool {
    signature_from_observation(observation)
        .is_ok_and(|observed| observed.stable_sha256 == expected.stable_sha256)
}

/// Returns the last valid generated failure literal found in captured output.
#[must_use]
pub fn signature_from_output(output: &str) -> Option<FailureSignature> {
    output.lines().rev().find_map(|line| {
        let line = line.trim();
        if !line.starts_with('{') || !line.ends_with('}') {
            return None;
        }
        signature_from_literal_json(line).ok()
    })
}

/// Matches any generated failure literal in bounded captured output.
#[must_use]
pub fn match_failure_output(output: &str, expected: &FailureSignature) -> bool {
    output.lines().any(|line| {
        let line = line.trim();
        line.starts_with('{')
            && line.ends_with('}')
            && signature_from_literal_json(line)
                .is_ok_and(|observed| observed.stable_sha256 == expected.stable_sha256)
    })
}

pub(crate) fn failure_literal(signature: &FailureSignature) -> Result<String, ReproError> {
    validate_signature(signature)?;
    let literal = FailureLiteral {
        exception_type: signature.exception_type.clone(),
        normalized_message: signature.normalized_message.clone(),
        stack_frames: signature.stack_frames.clone(),
        stable_sha256: signature.stable_sha256.clone(),
    };
    serde_json::to_string(&literal).map_err(|_| ReproError::SerializationFailed)
}

pub(crate) fn validate_signature(signature: &FailureSignature) -> Result<(), ReproError> {
    if !is_sha256_hex(&signature.stable_sha256)
        || signature.normalized_message.len() > MAX_MESSAGE_BYTES
        || signature.stack_frames.len() > MAX_FRAMES
        || signature
            .stack_frames
            .iter()
            .any(|frame| frame.len() > MAX_FRAME_BYTES)
        || signature
            .exception_type
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_EXCEPTION_TYPE_BYTES)
    {
        return Err(ReproError::InvalidSignature);
    }
    let observation = FailureObservation {
        exception_type: signature.exception_type.clone(),
        message: signature.normalized_message.clone(),
        stack_frames: signature.stack_frames.clone(),
    };
    let recomputed = signature_from_observation(&observation)?;
    if recomputed.stable_sha256 != signature.stable_sha256 {
        return Err(ReproError::InvalidSignature);
    }
    Ok(())
}

fn signature_from_literal_json(json: &str) -> Result<FailureSignature, ReproError> {
    let literal: FailureLiteral =
        serde_json::from_str(json).map_err(|_| ReproError::InvalidSignature)?;
    let observation = FailureObservation {
        exception_type: literal.exception_type,
        message: literal.normalized_message,
        stack_frames: literal.stack_frames,
    };
    let signature = signature_from_observation(&observation)?;
    if signature.stable_sha256 != literal.stable_sha256 {
        return Err(ReproError::InvalidSignature);
    }
    Ok(signature)
}

fn failure_score(event: &NormalizedEvent) -> u8 {
    let severity = event.severity.to_ascii_lowercase();
    let mut score: i32 = match severity.as_str() {
        "fatal" | "error" => 50,
        "warning" | "warn" => 20,
        _ => 0,
    };
    let mut searchable = event.message.to_ascii_lowercase();
    for value in event.attributes.values() {
        searchable.push(' ');
        searchable.push_str(&value.to_ascii_lowercase());
    }
    if ["panicked", "assertion", "failed", "exception", "error"]
        .iter()
        .any(|marker| searchable.contains(marker))
    {
        score = score.saturating_add(30);
    }
    if event.source.to_ascii_lowercase().contains("test") {
        score = score.saturating_add(10);
    }
    if find_exception_type(event).is_some() {
        score = score.saturating_add(10);
    }
    score as u8
}

fn has_explicit_failure_marker(event: &NormalizedEvent) -> bool {
    let message = event.message.to_ascii_lowercase();
    ["panicked", "assertion", "failed", "exception"]
        .iter()
        .any(|marker| message.contains(marker))
}

fn find_exception_type(event: &NormalizedEvent) -> Option<&str> {
    for wanted in [
        "exception.type",
        "exception_type",
        "error.type",
        "error_type",
        "type",
    ] {
        if let Some((_, value)) = event
            .attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
        {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn stack_frames(event: &NormalizedEvent) -> Vec<String> {
    for wanted in [
        "stack_frames",
        "stack.frames",
        "exception.stacktrace",
        "exception.stack_trace",
        "stacktrace",
        "stack_trace",
    ] {
        if let Some((_, value)) = event
            .attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
        {
            let frames: Vec<String> = value
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            if !frames.is_empty() {
                return frames;
            }
        }
    }
    event
        .message
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            line.starts_with("at ") || line.contains("::") || looks_like_location(line)
        })
        .map(str::to_owned)
        .collect()
}

fn looks_like_location(line: &str) -> bool {
    line.contains(".rs:") || line.contains(".js:") || line.contains(".py:")
}

fn normalize_message(message: &str) -> String {
    let message = ANSI.replace_all(message, "");
    let message = UUID.replace_all(&message, "<uuid>");
    let message = TIMESTAMP.replace_all(&message, "<timestamp>");
    let message = HEX_ADDRESS.replace_all(&message, "<hex>");
    let message = WINDOWS_PATH.replace_all(&message, "<path>");
    let message = POSIX_TEMP_PATH.replace_all(&message, "<path>");
    let message = SIGNED_NUMBER.replace_all(&message, "${1}<n>");
    let message = UNSIGNED_NUMBER.replace_all(&message, "<n>");
    WHITESPACE.replace_all(&message, " ").trim().to_owned()
}

fn normalize_frame(frame: &str) -> String {
    let frame = ANSI.replace_all(frame, "");
    let frame = HEX_ADDRESS.replace_all(&frame, "<hex>");
    WHITESPACE.replace_all(&frame, " ").trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::model::{AdapterId, IngestStatus};

    fn event(message: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: "1970-01-01T00:00:00Z".to_owned(),
            severity: "error".to_owned(),
            message: message.to_owned(),
            source: "test-runner".to_owned(),
            trace_id: None,
            span_id: None,
            attributes: std::collections::BTreeMap::new(),
        }
    }

    fn artifact(signals: Vec<String>) -> ArtifactDescriptor {
        ArtifactDescriptor {
            artifact_id: "artifact-1".to_owned(),
            adapter: AdapterId::TextStack,
            received_bytes: 10,
            content_sha256: "0".repeat(64),
            ingest_status: IngestStatus::Parsed,
            truncated: false,
            warnings: Vec::new(),
            injection_signals: signals,
        }
    }

    #[test]
    fn extraction_is_deterministic_and_tie_preserves_order() {
        let events = vec![
            event("assertion failed: expected 2"),
            event("panicked: second"),
        ];
        let first = extract_signature(&artifact(Vec::new()), &events).expect("first extraction");
        let second = extract_signature(&artifact(Vec::new()), &events).expect("second extraction");
        assert_eq!(first, second);
        assert!(first.signature.normalized_message.contains("expected"));
    }

    #[test]
    fn taint_is_rejected_before_signature_work() {
        let error = extract_signature(&artifact(vec!["signal".to_owned()]), &[event("failure")])
            .expect_err("taint must reject");
        assert_eq!(
            error,
            ReproError::Tainted(crate::contracts::session::SessionState::tainted())
        );
    }

    #[test]
    fn generated_literal_round_trips_and_matches_output() {
        let signature = signature_from_observation(&FailureObservation {
            exception_type: Some("AssertionError".to_owned()),
            message: "quote \" slash \\ tab\t uuid 123e4567-e89b-12d3-a456-426614174000".to_owned(),
            stack_frames: vec!["at repro::test (repro.rs:12)".to_owned()],
        })
        .expect("signature");
        let literal = failure_literal(&signature).expect("literal");
        assert_eq!(signature_from_output(&literal), Some(signature.clone()));
        assert!(match_failure_output(
            &format!("prefix\n{literal}\nsuffix"),
            &signature
        ));
    }
}
