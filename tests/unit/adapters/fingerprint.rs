#![forbid(unsafe_code)]

//! Redacted-content fingerprint checks through the published ingestion API.

use repro_anything::{
    contracts::model::AdapterId,
    model::{ArtifactInput, ArtifactPrepass, PreparedContent, PreparedEntry, PreparedEntryContent},
};

use super::common::{
    ARTIFACT_MODEL_JSON, fixture, json, manifest, pipeline, registry_with, text_input,
};

fn archive_input(entries: Vec<PreparedEntry>, signals: Vec<String>) -> ArtifactInput {
    ArtifactInput::new(
        "archive-unit-test",
        entries.iter().map(PreparedEntry::byte_len).sum(),
        ArtifactPrepass::new(PreparedContent::Archive(entries), signals),
    )
    .expect("valid archive input")
}

fn entry(path: &str, text: &str) -> PreparedEntry {
    PreparedEntry {
        path: path.to_owned(),
        content: PreparedEntryContent::Text(text.to_owned()),
    }
}

#[test]
fn content_hash_is_defined_over_redacted_normalization() {
    let model = json(ARTIFACT_MODEL_JSON);
    let field = &model["artifactDescriptor"]["properties"]["contentSha256"];
    assert_eq!(field["pattern"].as_str(), Some("^[a-f0-9]{64}$"));
    let description = field["description"].as_str().expect("description");
    assert_eq!(
        description,
        "SHA-256 of deterministic redacted normalization"
    );
}

#[test]
fn identical_redacted_content_produces_identical_descriptor_hash() {
    let registry = registry_with(&[(AdapterId::TextStack, 0.9)]);
    let first = text_input(Vec::new(), "Traceback\nRuntimeError: synthetic\n");
    let second = text_input(Vec::new(), "Traceback\nRuntimeError: synthetic\n");
    let first = pipeline(&registry).ingest(&first, None);
    let second = pipeline(&registry).ingest(&second, None);
    assert_eq!(
        first.artifact.content_sha256,
        second.artifact.content_sha256
    );
    assert_eq!(first.artifact.content_sha256.len(), 64);
    assert!(
        first
            .artifact
            .content_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn changed_redacted_content_changes_the_descriptor_hash() {
    let registry = registry_with(&[(AdapterId::TextStack, 0.9)]);
    let first = text_input(Vec::new(), "RuntimeError: synthetic one\n");
    let second = text_input(Vec::new(), "RuntimeError: synthetic two\n");
    let first = pipeline(&registry).ingest(&first, None);
    let second = pipeline(&registry).ingest(&second, None);
    assert_ne!(
        first.artifact.content_sha256,
        second.artifact.content_sha256
    );
}

#[test]
fn injection_signals_are_separate_from_the_content_hash() {
    let registry = registry_with(&[(AdapterId::TextStack, 0.9)]);
    let clean = text_input(Vec::new(), "redacted stack line");
    let tainted = text_input(vec!["hidden-char".to_owned()], "redacted stack line");
    let clean = pipeline(&registry).ingest(&clean, None);
    let tainted = pipeline(&registry).ingest(&tainted, None);
    assert_eq!(
        clean.artifact.content_sha256,
        tainted.artifact.content_sha256
    );
    assert!(clean.artifact.injection_signals.is_empty());
    assert_eq!(tainted.artifact.injection_signals, vec!["hidden-char"]);
}

#[test]
fn archive_fingerprint_depends_on_entry_order() {
    let registry = registry_with(&[(AdapterId::GithubActionsZip, 0.9)]);
    let first = archive_input(
        vec![entry("job.json", "a"), entry("logs/build.txt", "b")],
        Vec::new(),
    );
    let second = archive_input(
        vec![entry("logs/build.txt", "b"), entry("job.json", "a")],
        Vec::new(),
    );
    let first = pipeline(&registry).ingest(&first, None);
    let second = pipeline(&registry).ingest(&second, None);
    assert_ne!(
        first.artifact.content_sha256,
        second.artifact.content_sha256
    );
}

#[test]
fn sentry_equivalence_group_shares_one_semantic_hash() {
    let manifest = manifest();
    let nested = fixture(&manifest, "nested-error.json");
    let flat = fixture(&manifest, "flat-error.json");
    assert_eq!(
        nested["semanticSha256"].as_str(),
        flat["semanticSha256"].as_str()
    );
    assert_eq!(nested["semanticSha256"].as_str().expect("hash").len(), 64);
}
