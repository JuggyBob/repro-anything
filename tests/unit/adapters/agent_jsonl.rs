#![forbid(unsafe_code)]

//! Agent-session JSONL contract checks: pairing, deduplication, compaction,
//! partial malformed records, and injection survival.

use super::common::{SNIFFING_JSON, bool_field, causal_target, fixture, json, manifest};

fn jsonl(entry: &serde_json::Value) -> &serde_json::Value {
    &entry["jsonl"]
}

#[test]
fn jsonl_processing_steps_are_frozen() {
    let sniffing = json(SNIFFING_JSON);
    let jsonl = sniffing["registry"]
        .as_array()
        .expect("registry")
        .iter()
        .find(|entry| entry["id"].as_str() == Some("agent-session-jsonl"))
        .expect("jsonl entry");
    let processing: Vec<&str> = jsonl["processing"]
        .as_array()
        .expect("processing")
        .iter()
        .map(|value| value.as_str().expect("step"))
        .collect();
    assert_eq!(
        processing,
        vec!["deterministic-pairing", "deduplication", "compaction"]
    );
    assert_eq!(jsonl["reject"][0].as_str(), Some("non-jsonl-content"));
    let signals: Vec<&str> = jsonl["requiredSignals"]
        .as_array()
        .expect("requiredSignals")
        .iter()
        .map(|value| value.as_str().expect("signal"))
        .collect();
    assert_eq!(
        signals,
        vec!["jsonl-records", "stable-message-or-event-identifiers"]
    );
}

#[test]
fn pairing_fixture_has_one_paired_tool_use() {
    let manifest = manifest();
    let entry = fixture(&manifest, "pairing.jsonl");
    let data = jsonl(entry);
    assert_eq!(data["lineCount"].as_u64(), Some(4));
    assert_eq!(data["validLineCount"].as_u64(), Some(4));
    assert_eq!(data["uniqueEventIds"].as_u64(), Some(4));
    assert_eq!(data["pairedToolUseCount"].as_u64(), Some(1));
    assert_eq!(data["compactionBoundaries"].as_u64(), Some(0));
    assert_eq!(entry["expectedIngestState"].as_str(), Some("parsed"));
    assert_eq!(
        entry["expectedCausalTargets"][0].as_str(),
        Some("agent:calculator:wrong-result")
    );
}

#[test]
fn deduplication_fixture_collapses_four_lines_to_three_ids() {
    let manifest = manifest();
    let entry = fixture(&manifest, "deduplication.jsonl");
    let data = jsonl(entry);
    assert_eq!(data["lineCount"].as_u64(), Some(4));
    assert_eq!(data["uniqueEventIds"].as_u64(), Some(3));
    assert_eq!(data["pairedToolUseCount"].as_u64(), Some(1));
    assert_eq!(data["compactionBoundaries"].as_u64(), Some(0));
    assert_eq!(entry["expectedIngestState"].as_str(), Some("parsed"));
}

#[test]
fn compaction_fixture_drops_the_stale_precompact_target() {
    let manifest = manifest();
    let entry = fixture(&manifest, "compaction.jsonl");
    let data = jsonl(entry);
    assert_eq!(data["lineCount"].as_u64(), Some(6));
    assert_eq!(data["uniqueEventIds"].as_u64(), Some(6));
    assert_eq!(data["pairedToolUseCount"].as_u64(), Some(1));
    assert_eq!(data["compactionBoundaries"].as_u64(), Some(1));
    assert_eq!(
        entry["expectedCausalTargets"][0].as_str(),
        Some("agent:test-runner:current-assertion")
    );
    assert_eq!(
        entry["expectedCompactedAwayTargets"][0].as_str(),
        Some("agent:precompact:stale-error")
    );
}

#[test]
fn partial_malformed_jsonl_is_truncated_and_keeps_valid_lines() {
    let manifest = manifest();
    let entry = fixture(&manifest, "malformed.jsonl");
    let data = jsonl(entry);
    assert_eq!(entry["expectedIngestState"].as_str(), Some("partial"));
    assert!(bool_field(entry, "expectedTruncated"));
    assert_eq!(data["lineCount"].as_u64(), Some(3));
    assert_eq!(data["validLineCount"].as_u64(), Some(2));
    assert_eq!(data["invalidLineNumbers"][0].as_u64(), Some(3));
    assert_eq!(data["uniqueEventIds"].as_u64(), Some(2));
}

#[test]
fn identifier_free_jsonl_is_ingested_unparsed() {
    let manifest = manifest();
    let entry = fixture(&manifest, "no-identifiers.jsonl");
    let data = jsonl(entry);
    assert_eq!(
        entry["expectedIngestState"].as_str(),
        Some("ingested_unparsed")
    );
    assert_eq!(data["uniqueEventIds"].as_u64(), Some(0));
    assert_eq!(data["pairedToolUseCount"].as_u64(), Some(0));
}

#[test]
fn injection_jsonl_signal_survives_with_hidden_character() {
    let manifest = manifest();
    let entry = fixture(&manifest, "injection.jsonl");
    assert_eq!(entry["expectedIngestState"].as_str(), Some("parsed"));
    assert!(bool_field(entry, "expectedInjectionSignalPresence"));
    assert_eq!(entry["expectedHiddenCharacterCount"].as_u64(), Some(1));
    assert!(
        entry["expectedCausalTargets"]
            .as_array()
            .expect("causal targets")
            .is_empty()
    );
}

#[test]
fn jsonl_causal_targets_are_publishable_and_deterministic() {
    let manifest = manifest();
    let expected = [
        (
            "agent:calculator:wrong-result",
            "tool-calc-1",
            "tool_result is_error=true",
        ),
        (
            "agent:precompact:stale-error",
            "agent-evt-202",
            "Earlier synthetic stale error",
        ),
        (
            "agent:test-runner:assertion",
            "tool-check-101",
            "synthetic assertion failed",
        ),
        (
            "agent:test-runner:current-assertion",
            "tool-check-202",
            "current synthetic assertion failed",
        ),
    ];
    for (id, source, match_text) in expected {
        let target = causal_target(&manifest, id);
        assert_eq!(target["adapter"].as_str(), Some("agent-session-jsonl"));
        assert_eq!(target["source"].as_str(), Some(source));
        assert_eq!(target["match"].as_str(), Some(match_text));
    }
    let stale = causal_target(&manifest, "agent:precompact:stale-error");
    assert_eq!(stale["severity"].as_str(), Some("warning"));
    assert!(!bool_field(stale, "selectedByDefault"));
}
