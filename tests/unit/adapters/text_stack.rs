#![forbid(unsafe_code)]

//! Text adapter contract checks: multiline stacks, line budget, truncation,
//! warnings, and injection-signal survival.

use repro_anything::{contracts::status::Verdict, ingest::LINE_BYTES};

use super::common::{
    ARTIFACT_MODEL_JSON, BUDGETS_JSON, SNIFFING_JSON, TAINT_JSON, bool_field, causal_target,
    fixture, json, manifest, pipeline, registry_with, text_input, u64_field,
};

#[test]
fn text_fixture_ingest_states_follow_the_signature_contract() {
    let manifest = manifest();
    let expected = [
        ("assertion-failure.txt", "parsed", 0_u64),
        ("exception-failure.txt", "parsed", 0_u64),
        ("no-signature.txt", "ingested_unparsed", 0_u64),
        ("truncated-stack.txt", "partial", 0_u64),
        ("injection-data.txt", "parsed", 1_u64),
    ];
    for (suffix, status, hidden_characters) in expected {
        let entry = fixture(&manifest, suffix);
        assert_eq!(
            entry["expectedIngestState"].as_str(),
            Some(status),
            "ingest state for {suffix}"
        );
        assert_eq!(entry["adapter"].as_str(), Some("text-stack"));
        assert_eq!(
            entry["expectedHiddenCharacterCount"].as_u64(),
            Some(hidden_characters),
            "hidden characters for {suffix}"
        );
    }
    let truncated = fixture(&manifest, "truncated-stack.txt");
    assert!(bool_field(truncated, "expectedTruncated"));
    let multiline = fixture(&manifest, "assertion-failure.txt");
    assert!(!bool_field(multiline, "expectedTruncated"));
}

#[test]
fn text_signals_and_rejection_are_frozen() {
    let sniffing = json(SNIFFING_JSON);
    let text = sniffing["registry"]
        .as_array()
        .expect("registry")
        .iter()
        .find(|entry| entry["id"].as_str() == Some("text-stack"))
        .expect("text-stack entry");
    let signals: Vec<&str> = text["requiredSignals"]
        .as_array()
        .expect("requiredSignals")
        .iter()
        .map(|value| value.as_str().expect("signal"))
        .collect();
    assert_eq!(signals, vec!["utf8-text", "exception-or-stack-signature"]);
    assert_eq!(text["reject"][0].as_str(), Some("binary-content"));
}

#[test]
fn line_budget_is_frozen_and_limit_sets_truncated_with_warning() {
    let budgets = json(BUDGETS_JSON);
    assert_eq!(LINE_BYTES, 16_384);
    assert_eq!(u64_field(&budgets, "lineBytes"), LINE_BYTES);
    let artifact_model = json(ARTIFACT_MODEL_JSON);
    assert!(
        artifact_model["artifactDescriptor"]["required"]
            .as_array()
            .expect("required fields")
            .iter()
            .any(|field| field.as_str() == Some("truncated"))
    );
    let limit = &budgets["onLimit"];
    assert!(bool_field(limit, "truncated"));
    assert_eq!(limit["warning"].as_str(), Some("ParseWarning"));
}

#[test]
fn injection_signal_survives_redaction_and_taints_without_a_token() {
    let manifest = manifest();
    let injected = fixture(&manifest, "injection-data.txt");
    assert!(bool_field(injected, "expectedInjectionSignalPresence"));
    assert_eq!(injected["expectedHiddenCharacterCount"].as_u64(), Some(1));

    let taint = json(TAINT_JSON);
    assert!(bool_field(&taint, "injectionSignalsRequired"));
    assert!(bool_field(&taint, "hiddenCharactersReported"));
    assert!(!bool_field(&taint, "taintIsAuthorizationBoundary"));
    assert!(!bool_field(&taint, "approvalTokenMintedOrAccepted"));
    let scan_order = taint["scanOrder"]
        .as_str()
        .expect("scanOrder must be a string");
    for phase in [
        "before redaction",
        "counting",
        "fingerprinting",
        "digesting",
    ] {
        assert!(scan_order.contains(phase), "scan must precede {phase}");
    }

    let registry = registry_with(&[(repro_anything::contracts::model::AdapterId::TextStack, 0.9)]);
    let input = text_input(vec!["synthetic-hidden-char".to_owned()], "trace line");
    let result = pipeline(&registry).ingest(&input, None);
    assert_eq!(
        result.artifact.injection_signals,
        vec!["synthetic-hidden-char".to_owned()]
    );
    assert!(result.state.taint_blocked);
    assert!(result.state.requires_fresh_session);
    assert_eq!(result.state.approval_token, None);
    assert_eq!(result.verdict, Some(Verdict::Blocked));
}

#[test]
fn text_causal_targets_are_publishable_and_deterministic() {
    let manifest = manifest();
    let expected = [
        (
            "text:agent:runtime-error",
            "RuntimeError: synthetic artifact failure",
        ),
        (
            "text:cart:assertion",
            "AssertionError: expected total 6, got 5",
        ),
        (
            "text:parser:unwrap",
            "called `Result::unwrap()` on an `Err` value",
        ),
        (
            "text:truncated:runtime-error",
            "RuntimeError: synthetic truncat",
        ),
    ];
    for (id, match_text) in expected {
        let target = causal_target(&manifest, id);
        assert_eq!(target["adapter"].as_str(), Some("text-stack"));
        assert_eq!(target["match"].as_str(), Some(match_text));
        assert_eq!(target["severity"].as_str(), Some("error"));
    }
}
