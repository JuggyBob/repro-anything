#![forbid(unsafe_code)]

//! Status vocabulary: canonical labels only; forbidden labels are never
//! user-facing statuses.

use repro_anything::contracts::status::{
    BriefStatus, Confidence, IngestStatus, InternalCheckStatus, Verdict,
};

use crate::helpers::{collect_enum_values, field, json, string_array};

const VERDICTS: &[&str] = &[
    "REPRODUCED",
    "NOT_REPRODUCED",
    "INCONCLUSIVE",
    "FIX_PROVEN",
    "ERROR",
    "BLOCKED",
    "NEEDS_INPUT",
    "UNSUPPORTED",
];
const INTERNAL: &[&str] = &["verified_red", "verified_green", "flaky", "not_applicable"];
const BRIEF: &[&str] = &["complete", "partial", "insufficient", "needs_human_input"];
const INGEST: &[&str] = &[
    "parsed",
    "partial",
    "ingested_unparsed",
    "binary_attachment",
];
const CONFIDENCE: &[&str] = &["high", "medium", "low", "unknown"];
const FORBIDDEN: &[&str] = &["success", "pass", "ok", "green", "verified", "likely"];

fn same_set(actual: &[String], expected: &[&str]) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "fail-closed: enum length drift"
    );
    for label in expected {
        assert!(
            actual.iter().any(|value| value == label),
            "fail-closed: frozen label {label:?} is missing"
        );
    }
}

#[test]
fn frozen_vocabulary_enums_are_exact() {
    let vocab = json("contracts/status-vocabulary.json");
    same_set(&string_array(field(&vocab, "verdict"), "enum"), VERDICTS);
    same_set(
        &string_array(field(&vocab, "internalCheck"), "enum"),
        INTERNAL,
    );
    same_set(&string_array(field(&vocab, "brief"), "enum"), BRIEF);
    same_set(&string_array(field(&vocab, "ingest"), "enum"), INGEST);
    same_set(
        &string_array(field(&vocab, "confidence"), "enum"),
        CONFIDENCE,
    );
    same_set(&string_array(&vocab, "forbiddenUserFacing"), FORBIDDEN);
}

#[test]
fn confidence_scores_match_the_frozen_mapping() {
    let vocab = json("contracts/status-vocabulary.json");
    let scores = field(&vocab, "confidence");
    let scores = field(scores, "scores");
    let expected = [
        ("high", 0.9_f64),
        ("medium", 0.65),
        ("low", 0.35),
        ("unknown", 0.0),
    ];
    for (label, score) in expected {
        let observed = field(scores, label)
            .as_f64()
            .unwrap_or_else(|| panic!("fail-closed: {label} score is not numeric"));
        assert!(
            (observed - score).abs() < f64::EPSILON,
            "fail-closed: {label} confidence score drifted"
        );
    }
}

#[test]
fn forbidden_labels_never_appear_as_a_status_enum_value() {
    let vocab = json("contracts/status-vocabulary.json");
    let mut values = Vec::new();
    collect_enum_values(&vocab, &mut values);
    for label in FORBIDDEN {
        assert!(
            !values.iter().any(|value| value == label),
            "fail-closed: forbidden label {label:?} became a status value"
        );
    }
    let fix_proven = field(&vocab, "fixProvenMeaning")
        .as_str()
        .expect("frozen FIX_PROVEN meaning");
    assert!(
        fix_proven.contains("identical recorded conditions")
            && fix_proven.contains("not root-cause proof"),
        "fail-closed: FIX_PROVEN semantics drifted"
    );
}

#[test]
fn forbidden_labels_never_appear_in_any_mcp_tool_enum() {
    let tools = json("contracts/mcp-tools.json");
    let mut values = Vec::new();
    collect_enum_values(&tools, &mut values);
    for label in FORBIDDEN {
        assert!(
            !values.iter().any(|value| value == label),
            "fail-closed: MCP tool enum admits forbidden label {label:?}"
        );
    }
    let verdicts = VERDICTS
        .iter()
        .map(|label| (*label).to_owned())
        .collect::<Vec<_>>();
    assert!(
        verdicts.iter().all(|label| values.contains(label)),
        "fail-closed: MCP tool schemas dropped a canonical verdict"
    );
}

#[test]
fn product_status_types_serialize_to_the_frozen_labels() {
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::to_value(Verdict::Reproduced).unwrap(),
            "REPRODUCED",
        ),
        (
            serde_json::to_value(Verdict::NotReproduced).unwrap(),
            "NOT_REPRODUCED",
        ),
        (
            serde_json::to_value(Verdict::Inconclusive).unwrap(),
            "INCONCLUSIVE",
        ),
        (
            serde_json::to_value(Verdict::FixProven).unwrap(),
            "FIX_PROVEN",
        ),
        (serde_json::to_value(Verdict::Error).unwrap(), "ERROR"),
        (serde_json::to_value(Verdict::Blocked).unwrap(), "BLOCKED"),
        (
            serde_json::to_value(Verdict::NeedsInput).unwrap(),
            "NEEDS_INPUT",
        ),
        (
            serde_json::to_value(Verdict::Unsupported).unwrap(),
            "UNSUPPORTED",
        ),
        (
            serde_json::to_value(InternalCheckStatus::VerifiedRed).unwrap(),
            "verified_red",
        ),
        (
            serde_json::to_value(InternalCheckStatus::VerifiedGreen).unwrap(),
            "verified_green",
        ),
        (
            serde_json::to_value(InternalCheckStatus::Flaky).unwrap(),
            "flaky",
        ),
        (
            serde_json::to_value(InternalCheckStatus::NotApplicable).unwrap(),
            "not_applicable",
        ),
        (
            serde_json::to_value(BriefStatus::Complete).unwrap(),
            "complete",
        ),
        (
            serde_json::to_value(BriefStatus::Partial).unwrap(),
            "partial",
        ),
        (
            serde_json::to_value(BriefStatus::Insufficient).unwrap(),
            "insufficient",
        ),
        (
            serde_json::to_value(BriefStatus::NeedsHumanInput).unwrap(),
            "needs_human_input",
        ),
        (
            serde_json::to_value(IngestStatus::Parsed).unwrap(),
            "parsed",
        ),
        (
            serde_json::to_value(IngestStatus::Partial).unwrap(),
            "partial",
        ),
        (
            serde_json::to_value(IngestStatus::IngestedUnparsed).unwrap(),
            "ingested_unparsed",
        ),
        (
            serde_json::to_value(IngestStatus::BinaryAttachment).unwrap(),
            "binary_attachment",
        ),
        (serde_json::to_value(Confidence::High).unwrap(), "high"),
        (serde_json::to_value(Confidence::Medium).unwrap(), "medium"),
        (serde_json::to_value(Confidence::Low).unwrap(), "low"),
        (
            serde_json::to_value(Confidence::Unknown).unwrap(),
            "unknown",
        ),
    ];
    for (encoded, expected) in cases {
        assert_eq!(
            encoded.as_str().expect("status serializes to a string"),
            expected,
            "fail-closed: product status label drifted"
        );
        assert!(
            !FORBIDDEN.contains(&expected),
            "fail-closed: product exposes a forbidden status"
        );
    }
    assert!((Confidence::High.score() - 0.9).abs() < f64::EPSILON);
    assert!((Confidence::Medium.score() - 0.65).abs() < f64::EPSILON);
    assert!((Confidence::Low.score() - 0.35).abs() < f64::EPSILON);
    assert!((Confidence::Unknown.score()).abs() < f64::EPSILON);
}
