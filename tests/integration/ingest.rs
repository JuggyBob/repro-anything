//! End-to-end ingestion budget, truncation, and injection-signal checks.

use repro_anything::adapters::registry::AdapterRegistry;
use repro_anything::contracts::model::{AdapterId, NormalizedEvent};
use repro_anything::contracts::status::{IngestStatus, Verdict};
use repro_anything::ingest::{
    ARTIFACT_BYTES, IngestionPipeline, LINE_BYTES, ZIP_DECOMPRESSED_BYTES, ZIP_ENTRIES,
    ZIP_ENTRY_BYTES,
};
use repro_anything::model::{
    Adapter, AdapterError, AdapterResult, ArtifactInput, ArtifactPrepass, PreparedContent,
    PreparedEntry, SniffResult,
};

struct TextStub;

impl Adapter for TextStub {
    fn id(&self) -> AdapterId {
        AdapterId::TextStack
    }

    fn sniff(&self, content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        let matched = content.as_text().is_some();
        SniffResult::new(if matched { 0.9 } else { 0.0 }, Vec::new())
    }

    fn parse(&self, _content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        let event = NormalizedEvent {
            timestamp: "1970-01-01T00:00:00Z".to_owned(),
            severity: "error".to_owned(),
            message: "assertion failed".to_owned(),
            source: "text-stack".to_owned(),
            trace_id: None,
            span_id: None,
            attributes: Default::default(),
        };
        AdapterResult::new(IngestStatus::Parsed, vec![event], Vec::new(), false)
    }
}

fn registry() -> AdapterRegistry {
    let mut registry = AdapterRegistry::new();
    registry.register(TextStub).expect("text stub registration");
    registry
}

fn input(bytes: u64, content: PreparedContent, signals: Vec<String>) -> ArtifactInput {
    ArtifactInput::new(
        "artifact-ingest",
        bytes,
        ArtifactPrepass::new(content, signals),
    )
    .expect("ingestion input")
}

#[test]
fn frozen_budget_constants_match_the_contract() {
    assert_eq!(ARTIFACT_BYTES, 26_214_400);
    assert_eq!(ZIP_DECOMPRESSED_BYTES, 104_857_600);
    assert_eq!(ZIP_ENTRY_BYTES, 8_388_608);
    assert_eq!(ZIP_ENTRIES, 500);
    assert_eq!(LINE_BYTES, 16_384);
}

#[test]
fn oversized_artifact_is_clamped_and_reports_truncation() {
    let adapters = registry();
    let pipeline = IngestionPipeline::new(&adapters);
    let result = pipeline.ingest(
        &input(
            ARTIFACT_BYTES + 1,
            PreparedContent::Text("failure detail".to_owned()),
            Vec::new(),
        ),
        None,
    );
    assert!(result.artifact.truncated);
    assert_eq!(result.artifact.received_bytes, ARTIFACT_BYTES);
    assert!(
        result
            .artifact
            .warnings
            .iter()
            .any(|warning| warning.code == "artifact-budget-exceeded")
    );
    assert_eq!(result.verdict, None);
}

#[test]
fn oversized_line_is_truncated_with_a_parse_warning() {
    let adapters = registry();
    let pipeline = IngestionPipeline::new(&adapters);
    let long = "x".repeat(LINE_BYTES as usize + 100);
    let result = pipeline.ingest(&input(64, PreparedContent::Text(long), Vec::new()), None);
    assert!(result.artifact.truncated);
    assert!(
        result
            .artifact
            .warnings
            .iter()
            .any(|warning| warning.code == "line-budget-exceeded")
    );
    assert_eq!(result.artifact.ingest_status, IngestStatus::Parsed);
}

#[test]
fn injection_signals_survive_the_prepass_and_taint_the_result() {
    let adapters = registry();
    let pipeline = IngestionPipeline::new(&adapters);
    let signals = vec!["instruction-like artifact text".to_owned()];
    let result = pipeline.ingest(
        &input(
            64,
            PreparedContent::Text("failure detail".to_owned()),
            signals.clone(),
        ),
        None,
    );
    assert_eq!(result.artifact.injection_signals, signals);
    assert!(result.state.taint_blocked);
    assert!(result.state.requires_fresh_session);
    assert_eq!(result.state.approval_token, None);
    assert_eq!(result.verdict, Some(Verdict::Blocked));
    assert_eq!(result.events.len(), 1);
}

#[test]
fn fingerprint_covers_redacted_content_not_signals_or_raw_size() {
    let adapters = registry();
    let pipeline = IngestionPipeline::new(&adapters);
    let content = || PreparedContent::Text("redacted failure text".to_owned());
    let first = pipeline.ingest(&input(11, content(), Vec::new()), None);
    let second = pipeline.ingest(&input(99, content(), vec!["signal".to_owned()]), None);
    let different = pipeline.ingest(
        &input(
            11,
            PreparedContent::Text("different text".to_owned()),
            Vec::new(),
        ),
        None,
    );
    assert_eq!(
        first.artifact.content_sha256,
        second.artifact.content_sha256
    );
    assert_ne!(
        first.artifact.content_sha256,
        different.artifact.content_sha256
    );
    assert_eq!(first.artifact.content_sha256.len(), 64);
}

#[test]
fn explicit_adapter_selection_wins_over_sniff_precedence() {
    let mut adapters = AdapterRegistry::new();
    adapters.register(TextStub).expect("text stub");
    adapters.register(SelectedSentryStub).expect("sentry stub");
    let pipeline = IngestionPipeline::new(&adapters);
    let source = input(
        64,
        PreparedContent::Text("failure detail".to_owned()),
        Vec::new(),
    );
    let automatic = pipeline.ingest(&source, None);
    assert_eq!(automatic.artifact.adapter, AdapterId::TextStack);
    let explicit = pipeline.ingest(&source, Some(AdapterId::SentryEventJson));
    assert_eq!(explicit.artifact.adapter, AdapterId::SentryEventJson);
    assert_eq!(explicit.detection.adapter, AdapterId::SentryEventJson);
}

struct SelectedSentryStub;

impl Adapter for SelectedSentryStub {
    fn id(&self) -> AdapterId {
        AdapterId::SentryEventJson
    }

    fn sniff(&self, _content: &PreparedContent) -> Result<SniffResult, AdapterError> {
        SniffResult::new(0.9, Vec::new())
    }

    fn parse(&self, _content: &PreparedContent) -> Result<AdapterResult, AdapterError> {
        AdapterResult::new(IngestStatus::Parsed, Vec::new(), Vec::new(), false)
    }
}

#[test]
fn archive_entries_are_counted_only_as_redacted_content() {
    let adapters = registry();
    let pipeline = IngestionPipeline::new(&adapters);
    let entries = (0..3)
        .map(|index| PreparedEntry {
            path: format!("log-{index}.txt"),
            content: repro_anything::model::PreparedEntryContent::Text("failure".to_owned()),
        })
        .collect();
    let result = pipeline.ingest(
        &input(64, PreparedContent::Archive(entries), Vec::new()),
        None,
    );
    assert_eq!(result.artifact.content_sha256.len(), 64);
    assert!(!result.artifact.truncated);
}
