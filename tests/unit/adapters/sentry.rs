#![forbid(unsafe_code)]

//! Sentry adapter contract checks: nested/flat equivalence, identifiers,
//! malformed partial handling, and injection survival.

use super::common::{SNIFFING_JSON, bool_field, causal_target, fixture, json, manifest};

#[test]
fn nested_and_flat_forms_normalize_identically() {
    let manifest = manifest();
    let nested = fixture(&manifest, "nested-error.json");
    let flat = fixture(&manifest, "flat-error.json");
    assert_eq!(
        nested["normalizationEquivalenceGroup"].as_str(),
        flat["normalizationEquivalenceGroup"].as_str()
    );
    assert_eq!(
        nested["normalizationEquivalenceGroup"].as_str(),
        Some("sentry-typeerror-cart")
    );
    assert_eq!(
        nested["semanticSha256"].as_str(),
        flat["semanticSha256"].as_str()
    );
    assert_eq!(
        nested["semanticSha256"].as_str(),
        Some("9d13b99f711af25f464dcf5036f59e18611433dd1297c1ca6d7547f6ddbd0f65")
    );
    assert_eq!(nested["expectedIngestState"].as_str(), Some("parsed"));
    assert_eq!(flat["expectedIngestState"].as_str(), Some("parsed"));
    assert!(bool_field(nested, "jsonParseExpected"));
    assert!(bool_field(flat, "jsonParseExpected"));
}

#[test]
fn sentry_signals_and_non_object_rejection_are_frozen() {
    let sniffing = json(SNIFFING_JSON);
    let sentry = sniffing["registry"]
        .as_array()
        .expect("registry")
        .iter()
        .find(|entry| entry["id"].as_str() == Some("sentry-event-json"))
        .expect("sentry entry");
    let signals: Vec<&str> = sentry["requiredSignals"]
        .as_array()
        .expect("requiredSignals")
        .iter()
        .map(|value| value.as_str().expect("signal"))
        .collect();
    assert_eq!(
        signals,
        vec![
            "json-object",
            "sentry-event-identifiers",
            "exception-values-or-flat-form"
        ]
    );
    assert_eq!(sentry["reject"][0].as_str(), Some("non-object-root"));
}

#[test]
fn malformed_and_identifier_free_events_are_distinct() {
    let manifest = manifest();
    let malformed = fixture(&manifest, "malformed-event.json");
    assert_eq!(malformed["expectedIngestState"].as_str(), Some("partial"));
    assert!(bool_field(malformed, "expectedTruncated"));
    assert!(!bool_field(malformed, "jsonParseExpected"));
    assert_eq!(
        malformed["expectedCausalTargets"][0].as_str(),
        Some("sentry:truncated:range-error")
    );
    assert_eq!(malformed["expectedHiddenCharacterCount"].as_u64(), Some(0));

    let no_ids = fixture(&manifest, "no-identifiers.json");
    assert_eq!(
        no_ids["expectedIngestState"].as_str(),
        Some("ingested_unparsed")
    );
    assert!(bool_field(no_ids, "jsonParseExpected"));
    assert!(
        no_ids["expectedCausalTargets"]
            .as_array()
            .expect("causal targets")
            .is_empty()
    );
}

#[test]
fn injection_event_keeps_signal_and_hidden_character() {
    let manifest = manifest();
    let injected = fixture(&manifest, "injection-event.json");
    assert_eq!(injected["expectedIngestState"].as_str(), Some("parsed"));
    assert!(bool_field(injected, "expectedInjectionSignalPresence"));
    assert_eq!(injected["expectedHiddenCharacterCount"].as_u64(), Some(1));
    assert!(bool_field(injected, "jsonParseExpected"));
}

#[test]
fn sentry_causal_targets_are_publishable_and_deterministic() {
    let manifest = manifest();
    let expected = [
        (
            "sentry:agent:runtime-error",
            "synthetic/agent.py",
            "RuntimeError",
        ),
        (
            "sentry:cart:add-frame",
            "synthetic/cart.js",
            "function add at line 42",
        ),
        (
            "sentry:cart:typeerror",
            "exception",
            "TypeError: Cannot read properties of undefined",
        ),
        (
            "sentry:render:render-cart-frame",
            "synthetic/render.js",
            "function renderCart at line 18",
        ),
        (
            "sentry:truncated:range-error",
            "exception",
            "RangeError: synthetic truncat",
        ),
    ];
    for (id, source, match_text) in expected {
        let target = causal_target(&manifest, id);
        assert_eq!(target["adapter"].as_str(), Some("sentry-event-json"));
        assert_eq!(target["source"].as_str(), Some(source));
        assert_eq!(target["match"].as_str(), Some(match_text));
        assert_eq!(target["severity"].as_str(), Some("error"));
    }
}
