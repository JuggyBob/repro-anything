#![forbid(unsafe_code)]

//! Fixed sniff order, explicit precedence, threshold, and unsupported kinds.

use repro_anything::{
    adapters::registry::{AdapterRegistry, MINIMUM_CONFIDENCE, SNIFF_ORDER},
    contracts::{
        model::{AdapterId, IngestStatus},
        status::Verdict,
    },
    model::adapter_name,
};

use super::common::{
    SNIFFING_JSON, StubAdapter, bool_field, json, pipeline, registry_with, text_input,
};

#[test]
fn sniff_order_is_frozen_by_contract() {
    let sniffing = json(SNIFFING_JSON);
    let contract_order: Vec<&str> = sniffing["registry"]
        .as_array()
        .expect("registry must be an array")
        .iter()
        .map(|entry| entry["id"].as_str().expect("registry id"))
        .collect();
    let published_order: Vec<&str> = SNIFF_ORDER.iter().map(|id| adapter_name(*id)).collect();
    assert_eq!(published_order, contract_order);
    assert_eq!(published_order.len(), 4);
}

#[test]
fn threshold_and_selection_flags_match_contract() {
    let sniffing = json(SNIFFING_JSON);
    assert_eq!(
        sniffing["minimumConfidence"].as_f64(),
        Some(MINIMUM_CONFIDENCE)
    );
    assert_eq!(MINIMUM_CONFIDENCE, 0.6);
    assert_eq!(
        sniffing["belowThresholdStatus"].as_str(),
        Some("ingested_unparsed")
    );
    assert_eq!(sniffing["noMatchVerdict"].as_str(), Some("UNSUPPORTED"));
    assert!(bool_field(&sniffing, "explicitAdapterWins"));
}

#[test]
fn required_signals_and_rejections_are_frozen_per_adapter() {
    let sniffing = json(SNIFFING_JSON);
    let expected = [
        (
            "text-stack",
            vec!["utf8-text", "exception-or-stack-signature"],
            vec!["binary-content"],
        ),
        (
            "github-actions-zip",
            vec![
                "zip-central-directory",
                "github-actions-job-or-log-structure",
            ],
            vec![
                "archive-link-entry",
                "unsafe-entry-path",
                "zip-budget-exceeded",
            ],
        ),
        (
            "sentry-event-json",
            vec![
                "json-object",
                "sentry-event-identifiers",
                "exception-values-or-flat-form",
            ],
            vec!["non-object-root"],
        ),
        (
            "agent-session-jsonl",
            vec!["jsonl-records", "stable-message-or-event-identifiers"],
            vec!["non-jsonl-content"],
        ),
    ];
    let registry = sniffing["registry"]
        .as_array()
        .expect("registry must be an array");
    for (id, signals, rejects) in expected {
        let entry = registry
            .iter()
            .find(|candidate| candidate["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing registry entry {id}"));
        let found_signals: Vec<&str> = entry["requiredSignals"]
            .as_array()
            .expect("requiredSignals")
            .iter()
            .map(|value| value.as_str().expect("signal string"))
            .collect();
        assert_eq!(found_signals, signals, "signals for {id}");
        let found_rejects: Vec<&str> = entry["reject"]
            .as_array()
            .expect("reject")
            .iter()
            .map(|value| value.as_str().expect("reject string"))
            .collect();
        assert_eq!(found_rejects, rejects, "rejections for {id}");
    }
}

#[test]
fn equal_confidence_ties_resolve_to_frozen_sniff_order() {
    let registry = registry_with(&[
        (AdapterId::AgentSessionJsonl, 0.9),
        (AdapterId::SentryEventJson, 0.9),
        (AdapterId::GithubActionsZip, 0.9),
        (AdapterId::TextStack, 0.9),
    ]);
    assert_eq!(
        registry.registered_ids(),
        SNIFF_ORDER.to_vec(),
        "registration order must not change sniff order"
    );
    let input = text_input(Vec::new(), "tie");
    let result = pipeline(&registry).ingest(&input, None);
    assert_eq!(result.artifact.adapter, AdapterId::TextStack);
}

#[test]
fn explicit_adapter_wins_over_a_higher_confidence_candidate() {
    let registry = registry_with(&[
        (AdapterId::TextStack, 0.99),
        (AdapterId::SentryEventJson, 0.7),
    ]);
    let input = text_input(Vec::new(), "explicit");
    let result = pipeline(&registry).ingest(&input, Some(AdapterId::SentryEventJson));
    assert_eq!(result.artifact.adapter, AdapterId::SentryEventJson);
    assert_eq!(result.artifact.ingest_status, IngestStatus::Parsed);
    assert!(result.detection.supported);
}

#[test]
fn below_threshold_is_ingested_unparsed_with_a_warning() {
    let registry = registry_with(&[(AdapterId::TextStack, 0.59)]);
    let input = text_input(Vec::new(), "weak candidate");
    let result = pipeline(&registry).ingest(&input, None);
    assert_eq!(
        result.artifact.ingest_status,
        IngestStatus::IngestedUnparsed
    );
    assert_eq!(result.artifact.adapter, AdapterId::TextStack);
    assert!(!result.detection.supported);
    assert!(
        result
            .artifact
            .warnings
            .iter()
            .any(|warning| { warning.code == "adapter-confidence-below-threshold" })
    );
}

#[test]
fn no_match_yields_unsupported_verdict() {
    let registry = AdapterRegistry::new();
    let input = text_input(Vec::new(), "nothing matches");
    let result = pipeline(&registry).ingest(&input, None);
    assert_eq!(result.verdict, Some(Verdict::Unsupported));
    assert_eq!(result.artifact.adapter, AdapterId::None);
    assert_eq!(
        result.artifact.ingest_status,
        IngestStatus::IngestedUnparsed
    );
}

#[test]
fn a_rejected_candidate_does_not_block_a_later_match() {
    let mut registry = AdapterRegistry::new();
    registry
        .register(StubAdapter::rejected(AdapterId::TextStack))
        .expect("rejected stub registration");
    registry
        .register(StubAdapter::matched(AdapterId::SentryEventJson, 0.8))
        .expect("matched stub registration");
    let input = text_input(Vec::new(), "rejected then matched");
    let result = pipeline(&registry).ingest(&input, None);
    assert_eq!(result.artifact.adapter, AdapterId::SentryEventJson);
    assert_eq!(result.artifact.ingest_status, IngestStatus::Parsed);
    assert!(result.artifact.warnings.is_empty());
}

#[test]
fn unsupported_kind_is_never_promoted_by_explicit_selection() {
    let registry = registry_with(&[(AdapterId::TextStack, 0.9)]);
    let input = text_input(Vec::new(), "unsupported kind");
    let result = pipeline(&registry).ingest(&input, Some(AdapterId::None));
    assert_eq!(result.artifact.adapter, AdapterId::None);
    assert_eq!(
        result.artifact.ingest_status,
        IngestStatus::IngestedUnparsed
    );
    assert_eq!(result.verdict, Some(Verdict::Error));
    assert!(
        result
            .artifact
            .warnings
            .iter()
            .any(|warning| warning.code == "adapter-not-registered")
    );
}
