//! Independent checks of the frozen adapter sniff registry.
//!
//! These tests register deterministic stub adapters; no real artifact parser
//! is involved. The registry's precedence, threshold, and registration rules
//! are exercised through its public API only.

use repro_anything::adapters::registry::{
    AdapterRegistry, Detection, MINIMUM_CONFIDENCE, RegistryError, SNIFF_ORDER,
};
use repro_anything::contracts::model::{AdapterId, NormalizedEvent};
use repro_anything::contracts::status::IngestStatus;
use repro_anything::model::{Adapter, AdapterError, AdapterResult, PreparedContent, SniffResult};

struct StubAdapter {
    id: AdapterId,
    confidence: f64,
    matched: bool,
    fail_sniff: bool,
}

impl StubAdapter {
    fn matched(id: AdapterId, confidence: f64) -> Self {
        Self {
            id,
            confidence,
            matched: true,
            fail_sniff: false,
        }
    }

    fn rejected(id: AdapterId) -> Self {
        Self {
            id,
            confidence: 0.0,
            matched: false,
            fail_sniff: false,
        }
    }

    fn failing(id: AdapterId) -> Self {
        Self {
            id,
            confidence: 0.9,
            matched: true,
            fail_sniff: true,
        }
    }
}

fn event() -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: "assertion failed".to_owned(),
        source: "stub".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: std::collections::BTreeMap::new(),
    }
}

impl Adapter for StubAdapter {
    fn id(&self) -> AdapterId {
        self.id
    }

    fn sniff(&self, _content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        if self.fail_sniff {
            return Err(AdapterError::InvalidConfidence);
        }
        if self.matched {
            SniffResult::new(self.confidence, Vec::new())
        } else {
            SniffResult::no_match(Vec::new())
        }
    }

    fn parse(&self, _content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        AdapterResult::new(IngestStatus::Parsed, vec![event()], Vec::new(), false)
    }
}

#[test]
fn frozen_sniff_precedence_is_registration_order_independent() {
    let content = PreparedContent::Text("request failed".to_owned());
    let mut reverse = AdapterRegistry::new();
    for (id, confidence) in [
        (AdapterId::AgentSessionJsonl, 0.95),
        (AdapterId::SentryEventJson, 0.85),
        (AdapterId::GithubActionsZip, 0.75),
        (AdapterId::TextStack, 0.65),
    ] {
        reverse
            .register(StubAdapter::matched(id, confidence))
            .expect("registration");
    }
    let mut forward = AdapterRegistry::new();
    for (id, confidence) in [
        (AdapterId::TextStack, 0.65),
        (AdapterId::GithubActionsZip, 0.75),
        (AdapterId::SentryEventJson, 0.85),
        (AdapterId::AgentSessionJsonl, 0.95),
    ] {
        forward
            .register(StubAdapter::matched(id, confidence))
            .expect("registration");
    }

    let detected = reverse.detect(&content, None).expect("detection");
    assert!(matches!(
        detected,
        Detection::Selected {
            adapter: AdapterId::AgentSessionJsonl,
            ..
        }
    ));
    assert_eq!(
        reverse.detect(&content, None),
        forward.detect(&content, None)
    );
    assert_eq!(reverse.registered_ids(), SNIFF_ORDER.to_vec());

    // The frozen threshold is inclusive: an adapter exactly at the boundary is
    // selected, while the below-threshold case is asserted separately.
    let mut boundary = AdapterRegistry::new();
    boundary
        .register(StubAdapter::matched(
            AdapterId::TextStack,
            MINIMUM_CONFIDENCE,
        ))
        .expect("boundary registration");
    assert!(matches!(
        boundary.detect(&content, None).expect("boundary detection"),
        Detection::Selected {
            adapter: AdapterId::TextStack,
            ..
        }
    ));
}

#[test]
fn equal_confidence_ties_resolve_to_frozen_sniff_order() {
    let content = PreparedContent::Text("tie".to_owned());
    let mut registry = AdapterRegistry::new();
    for id in [
        AdapterId::AgentSessionJsonl,
        AdapterId::SentryEventJson,
        AdapterId::GithubActionsZip,
        AdapterId::TextStack,
    ] {
        registry
            .register(StubAdapter::matched(id, 0.9))
            .expect("registration");
    }
    let detected = registry.detect(&content, None).expect("detection");
    assert!(matches!(
        detected,
        Detection::Selected {
            adapter: AdapterId::TextStack,
            ..
        }
    ));
}

#[test]
fn explicit_selection_wins_but_threshold_still_applies() {
    let content = PreparedContent::Text("explicit".to_owned());
    let mut registry = AdapterRegistry::new();
    registry
        .register(StubAdapter::matched(AdapterId::TextStack, 0.99))
        .expect("registration");
    registry
        .register(StubAdapter::matched(AdapterId::SentryEventJson, 0.7))
        .expect("registration");

    let detected = registry
        .detect(&content, Some(AdapterId::SentryEventJson))
        .expect("explicit detection");
    assert!(matches!(
        detected,
        Detection::Selected {
            adapter: AdapterId::SentryEventJson,
            ..
        }
    ));

    let mut weak = AdapterRegistry::new();
    weak.register(StubAdapter::matched(
        AdapterId::SentryEventJson,
        MINIMUM_CONFIDENCE - 0.01,
    ))
    .expect("registration");
    assert!(matches!(
        weak.detect(&content, Some(AdapterId::SentryEventJson))
            .expect("weak detection"),
        Detection::BelowThreshold {
            adapter: AdapterId::SentryEventJson,
            ..
        }
    ));

    assert_eq!(
        registry.detect(&content, Some(AdapterId::GithubActionsZip)),
        Err(RegistryError::AdapterNotRegistered(
            AdapterId::GithubActionsZip
        ))
    );
}

#[test]
fn weak_matches_rejections_and_failures_are_distinct() {
    let content = PreparedContent::Text("weak".to_owned());

    let mut weak = AdapterRegistry::new();
    weak.register(StubAdapter::matched(
        AdapterId::TextStack,
        MINIMUM_CONFIDENCE - 0.01,
    ))
    .expect("registration");
    assert!(matches!(
        weak.detect(&content, None).expect("weak detection"),
        Detection::BelowThreshold {
            adapter: AdapterId::TextStack,
            ..
        }
    ));

    let mut rejected = AdapterRegistry::new();
    rejected
        .register(StubAdapter::rejected(AdapterId::TextStack))
        .expect("registration");
    assert!(matches!(
        rejected.detect(&content, None).expect("rejection"),
        Detection::Unsupported { warnings } if warnings.is_empty()
    ));

    let mut failing = AdapterRegistry::new();
    failing
        .register(StubAdapter::failing(AdapterId::TextStack))
        .expect("registration");
    assert!(matches!(
        failing.detect(&content, None).expect("sniff failure"),
        Detection::Unsupported { warnings }
            if warnings.iter().any(|warning| warning.code == "adapter-sniff-failed")
    ));

    let empty = AdapterRegistry::new();
    assert!(matches!(
        empty.detect(&content, None).expect("empty registry"),
        Detection::Unsupported { .. }
    ));
    assert!(empty.is_empty());
}

#[test]
fn duplicate_and_non_artifact_registration_are_refused() {
    let mut registry = AdapterRegistry::new();
    registry
        .register(StubAdapter::matched(AdapterId::TextStack, 0.9))
        .expect("first registration");
    assert_eq!(
        registry.register(StubAdapter::matched(AdapterId::TextStack, 0.8)),
        Err(RegistryError::DuplicateAdapter(AdapterId::TextStack))
    );
    assert_eq!(
        registry.register(StubAdapter::rejected(AdapterId::None)),
        Err(RegistryError::UnsupportedAdapter(AdapterId::None))
    );
    assert!(registry.contains(AdapterId::TextStack));
    assert!(!registry.contains(AdapterId::None));
}

#[test]
fn parse_requires_a_registered_adapter() {
    let content = PreparedContent::Text("parse".to_owned());
    let mut registry = AdapterRegistry::new();
    registry
        .register(StubAdapter::matched(AdapterId::TextStack, 0.9))
        .expect("registration");
    let parsed = registry
        .parse(AdapterId::TextStack, &content)
        .expect("parse");
    assert_eq!(parsed.events().len(), 1);
    assert_eq!(parsed.ingest_status(), IngestStatus::Parsed);
    assert_eq!(
        registry.parse(AdapterId::SentryEventJson, &content),
        Err(RegistryError::AdapterNotRegistered(
            AdapterId::SentryEventJson
        ))
    );
}
