#![forbid(unsafe_code)]

//! Artifact model, sniff thresholds, and redacted normalization.

use std::collections::BTreeMap;

use repro_anything::contracts::model::{AdapterId, ArtifactDescriptor, NormalizedEvent};
use repro_anything::contracts::status::{Confidence, IngestStatus};

use crate::helpers::{field, json, string_array};

#[test]
fn artifact_descriptor_shape_and_bounds_are_frozen() {
    let model = json("contracts/artifact-model.json");
    let descriptor = field(&model, "artifactDescriptor");
    let required = string_array(descriptor, "required");
    assert_eq!(
        required,
        vec![
            "artifactId",
            "adapter",
            "receivedBytes",
            "contentSha256",
            "ingestStatus",
            "truncated",
            "warnings",
            "injectionSignals",
        ],
        "fail-closed: ArtifactDescriptor required members drifted"
    );
    assert!(required.contains(&"injectionSignals".to_owned()));
    let properties = field(descriptor, "properties");
    let enum_values = field(field(properties, "adapter"), "enum")
        .as_array()
        .expect("frozen adapter enum");
    let adapter_labels: Vec<&str> = enum_values
        .iter()
        .map(|value| value.as_str().expect("adapter label"))
        .collect();
    assert_eq!(
        adapter_labels,
        vec![
            "text-stack",
            "github-actions-zip",
            "sentry-event-json",
            "agent-session-jsonl",
            "none"
        ]
    );
    let received = field(properties, "receivedBytes");
    assert_eq!(field(received, "maximum").as_u64(), Some(26_214_400));
    assert_eq!(field(received, "minimum").as_u64(), Some(0));
    let sha = field(field(properties, "contentSha256"), "pattern")
        .as_str()
        .expect("sha pattern");
    assert_eq!(sha, "^[a-f0-9]{64}$");
    let ingest = field(field(properties, "ingestStatus"), "enum")
        .as_array()
        .expect("ingest enum");
    let ingest_labels: Vec<&str> = ingest
        .iter()
        .map(|value| value.as_str().expect("ingest label"))
        .collect();
    assert_eq!(
        ingest_labels,
        vec![
            "parsed",
            "partial",
            "ingested_unparsed",
            "binary_attachment"
        ]
    );
    let injection = field(properties, "injectionSignals");
    assert_eq!(
        injection.get("description").and_then(|v| v.as_str()),
        Some("Required; scanned before redaction")
    );
    assert_eq!(
        descriptor
            .get("additionalProperties")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn normalized_event_pins_the_frozen_clock_and_redacted_message() {
    let model = json("contracts/artifact-model.json");
    let event = field(&model, "normalizedEvent");
    assert_eq!(
        string_array(event, "required"),
        vec!["timestamp", "severity", "message", "source", "attributes"]
    );
    let properties = field(event, "properties");
    assert_eq!(
        field(field(properties, "timestamp"), "const").as_str(),
        Some("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        field(field(properties, "message"), "description").as_str(),
        Some("Redacted")
    );
    let attributes = field(properties, "attributes");
    assert_eq!(field(attributes, "type").as_str(), Some("object"));
    assert_eq!(
        event.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn parse_warning_carries_a_bounded_message_and_optional_limit() {
    let model = json("contracts/artifact-model.json");
    let defs = field(&model, "$defs");
    let warning = field(defs, "parseWarning");
    assert_eq!(string_array(warning, "required"), vec!["code", "message"]);
    let properties = field(warning, "properties");
    assert_eq!(
        field(field(properties, "message"), "maxLength").as_u64(),
        Some(8192)
    );
    assert!(
        field(properties, "limit").get("type").is_some(),
        "fail-closed: ParseWarning.limit must be typed"
    );
    assert_eq!(
        warning
            .get("additionalProperties")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn sniff_registry_and_thresholds_are_frozen() {
    let sniff = json("contracts/adapter-sniffing.json");
    assert_eq!(
        sniff.get("explicitAdapterWins").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(field(&sniff, "minimumConfidence").as_f64(), Some(0.6));
    assert_eq!(
        field(&sniff, "belowThresholdStatus").as_str(),
        Some("ingested_unparsed")
    );
    assert_eq!(
        field(&sniff, "noMatchVerdict").as_str(),
        Some("UNSUPPORTED")
    );
    let registry = field(&sniff, "registry")
        .as_array()
        .expect("registry array");
    assert_eq!(registry.len(), 4);
    let expected_ids = [
        "text-stack",
        "github-actions-zip",
        "sentry-event-json",
        "agent-session-jsonl",
    ];
    for (adapter, expected) in registry.iter().zip(expected_ids.iter()) {
        assert_eq!(
            field(adapter, "id").as_str(),
            Some(*expected),
            "fail-closed: adapter registry order drifted"
        );
        assert_eq!(field(adapter, "kind").as_str(), Some(*expected));
        assert!(
            field(adapter, "requiredSignals")
                .as_array()
                .expect("signals")
                .len()
                >= 2,
            "fail-closed: adapter {expected} lacks required sniff signals"
        );
        assert!(
            !field(adapter, "reject")
                .as_array()
                .expect("reject")
                .is_empty(),
            "fail-closed: adapter {expected} lacks rejection signals"
        );
    }
}

#[test]
fn archive_guards_are_frozen_and_consistent_with_budgets() {
    let sniff = json("contracts/adapter-sniffing.json");
    let guards = field(&sniff, "archiveGuards");
    let budgets = json("contracts/budgets.json");
    assert_eq!(
        field(guards, "decompressedBytes").as_u64(),
        field(&budgets, "zipDecompressedBytes").as_u64()
    );
    assert_eq!(
        field(guards, "entryBytes").as_u64(),
        field(&budgets, "zipEntryBytes").as_u64()
    );
    assert_eq!(
        field(guards, "entries").as_u64(),
        field(&budgets, "zipEntries").as_u64()
    );
    assert_eq!(
        guards.get("rejectLinks").and_then(|v| v.as_bool()),
        Some(true)
    );
    let rejected = string_array(guards, "rejectPaths");
    assert_eq!(
        rejected,
        vec![
            "absolute",
            "..",
            "UNC",
            "device-name",
            "trailing-dot-or-space",
            "NTFS-ADS",
            "symlink"
        ]
    );
}

#[test]
fn confidence_scores_are_consistent_with_the_sniff_threshold() {
    let sniff = json("contracts/adapter-sniffing.json");
    let threshold = field(&sniff, "minimumConfidence")
        .as_f64()
        .expect("threshold");
    let vocab = json("contracts/status-vocabulary.json");
    let scores = field(field(&vocab, "confidence"), "scores");
    assert_eq!(threshold, 0.6);
    assert_eq!(field(scores, "low").as_f64(), Some(0.35));
    assert_eq!(field(scores, "medium").as_f64(), Some(0.65));
    assert!(
        field(scores, "low").as_f64().unwrap() < threshold
            && threshold <= field(scores, "medium").as_f64().unwrap(),
        "fail-closed: sniff threshold must sit between low and medium confidence"
    );
    assert_eq!(Confidence::Low.score(), 0.35);
    assert_eq!(Confidence::Medium.score(), 0.65);
}

#[test]
fn product_artifact_types_preserve_required_injection_signals_and_frozen_clock() {
    let descriptor = ArtifactDescriptor {
        artifact_id: "artifact-1".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 42,
        content_sha256: "0".repeat(64),
        ingest_status: IngestStatus::IngestedUnparsed,
        truncated: false,
        warnings: Vec::new(),
        injection_signals: Vec::new(),
    };
    let encoded = serde_json::to_value(&descriptor).expect("serialize descriptor");
    // The Rust contract type carries the required signals as a non-optional
    // member (serde emits its snake_case field name).
    assert!(encoded.get("injection_signals").is_some());
    assert_eq!(
        encoded["injection_signals"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(encoded["adapter"].as_str(), Some("text-stack"));
    assert_eq!(encoded["ingest_status"].as_str(), Some("ingested_unparsed"));

    let event = NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "ERROR".to_owned(),
        message: "[REDACTED_EMAIL]".to_owned(),
        source: "text-stack".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    };
    let encoded = serde_json::to_value(&event).expect("serialize event");
    assert_eq!(encoded["timestamp"].as_str(), Some("1970-01-01T00:00:00Z"));
    assert!(encoded.get("trace_id").is_some());
    assert!(encoded.get("span_id").is_some());
}
