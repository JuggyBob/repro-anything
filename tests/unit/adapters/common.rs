#![forbid(unsafe_code)]

//! Shared helpers for the independent adapter suite.
//!
//! Every constant is read from a frozen, publishable artifact. This module
//! never reads private holdouts and never guesses a private implementation API.

use serde_json::Value;

use repro_anything::{
    adapters::registry::AdapterRegistry,
    contracts::{
        model::{AdapterId, NormalizedEvent},
        status::IngestStatus,
    },
    ingest::IngestionPipeline,
    model::{
        Adapter, AdapterError, AdapterResult, ArtifactInput, ArtifactPrepass, PreparedContent,
        SniffResult,
    },
};

pub const MANIFEST_JSON: &str = include_str!("../../fixtures/manifest.json");
pub const ARTIFACT_MODEL_JSON: &str = include_str!("../../../contracts/artifact-model.json");
pub const SNIFFING_JSON: &str = include_str!("../../../contracts/adapter-sniffing.json");
pub const BUDGETS_JSON: &str = include_str!("../../../contracts/budgets.json");
pub const TAINT_JSON: &str = include_str!("../../../contracts/taint-contract.json");

#[must_use]
pub fn json(source: &str) -> Value {
    serde_json::from_str(source).expect("frozen JSON artifact must parse")
}

#[must_use]
pub fn manifest() -> Value {
    json(MANIFEST_JSON)
}

#[must_use]
pub fn fixture<'a>(manifest: &'a Value, suffix: &str) -> &'a Value {
    manifest["fixtures"]
        .as_array()
        .expect("manifest.fixtures must be an array")
        .iter()
        .find(|entry| {
            entry["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(suffix))
        })
        .unwrap_or_else(|| panic!("missing fixture ending with {suffix}"))
}

#[must_use]
pub fn causal_target<'a>(manifest: &'a Value, id: &str) -> &'a Value {
    manifest["causalTargets"]
        .get(id)
        .unwrap_or_else(|| panic!("missing causal target {id}"))
}

#[must_use]
pub fn bool_field(value: &Value, key: &str) -> bool {
    value[key]
        .as_bool()
        .unwrap_or_else(|| panic!("{key} must be a boolean"))
}

#[must_use]
pub fn u64_field(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} must be an unsigned integer"))
}

#[must_use]
pub fn text_input(signals: Vec<String>, text: &str) -> ArtifactInput {
    ArtifactInput::new(
        "adapter-unit-test",
        text.len() as u64,
        ArtifactPrepass::new(PreparedContent::Text(text.to_owned()), signals),
    )
    .expect("valid artifact input")
}

#[must_use]
pub fn event() -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: "synthetic failure".to_owned(),
        source: "synthetic/test.rs".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: std::collections::BTreeMap::new(),
    }
}

/// Deterministic stand-in used only to exercise the public registry and
/// pipeline. It never reads an artifact and never produces a real verdict.
#[derive(Clone, Copy, Debug)]
pub struct StubAdapter {
    id: AdapterId,
    confidence: f64,
    matched: bool,
}

impl StubAdapter {
    #[must_use]
    pub const fn matched(id: AdapterId, confidence: f64) -> Self {
        Self {
            id,
            confidence,
            matched: true,
        }
    }

    #[must_use]
    pub const fn rejected(id: AdapterId) -> Self {
        Self {
            id,
            confidence: 0.0,
            matched: false,
        }
    }
}

impl Adapter for StubAdapter {
    fn id(&self) -> AdapterId {
        self.id
    }

    fn sniff(&self, _content: &PreparedContent) -> Result<SniffResult, AdapterError> {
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

#[must_use]
pub fn registry_with(adapters: &[(AdapterId, f64)]) -> AdapterRegistry {
    let mut registry = AdapterRegistry::new();
    for (id, confidence) in adapters {
        registry
            .register(StubAdapter::matched(*id, *confidence))
            .expect("stub registration");
    }
    registry
}

#[must_use]
pub fn pipeline(registry: &AdapterRegistry) -> IngestionPipeline<'_> {
    IngestionPipeline::new(registry)
}
