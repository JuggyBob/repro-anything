#![forbid(unsafe_code)]

//! Shared, data-free fixtures for the adversarial fail-closed suite.
//! Every workspace is created under this role's own reports namespace.

use std::collections::BTreeMap;
use std::path::PathBuf;

use repro_anything::contracts::model::{
    AdapterId, ArtifactDescriptor, IngestStatus, NormalizedEvent, ParseWarning,
};
use repro_anything::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use repro_anything::security::RunnerCatalogue;

/// A unique, absolute, capability-rooted workspace owned by this role.
pub fn workspace_root(label: &str) -> PathBuf {
    let relative = PathBuf::from("reports")
        .join("w3")
        .join("adversarial-tester")
        .join("tmp")
        .join(format!("{label}-{}", std::process::id()));
    let absolute = std::env::current_dir()
        .expect("adversarial suite must have a working directory")
        .join(relative);
    std::fs::create_dir_all(&absolute).expect("create adversarial workspace root");
    absolute
}

/// A catalogue built from three absolute, non-symlink, non-shell files.
/// The test executable itself satisfies the pinned absolute-file checks.
pub fn catalogue() -> RunnerCatalogue {
    let exe = std::env::current_exe().expect("current test executable");
    RunnerCatalogue::new(exe.clone(), exe.clone(), exe).expect("closed runner catalogue")
}

pub fn command(runner: RunnerKind, argv: &[&str]) -> CommandSpec {
    CommandSpec {
        runner,
        argv: argv.iter().map(|value| (*value).to_owned()).collect(),
        command_provenance: CommandProvenance::Template,
    }
}

pub fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-adversarial".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 64,
        content_sha256: "a".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: vec![ParseWarning {
            code: "adversarial-fixture".to_owned(),
            message: "synthetic fixture".to_owned(),
            limit: None,
        }],
        injection_signals: signals,
    }
}

/// Check forbidden status labels as whole words: substrings such as the `ok`
/// inside `approvalToken` are legitimate field names, not status labels.
pub fn assert_no_forbidden_labels(text: &str) {
    let words: Vec<&str> = text
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    for forbidden in ["success", "pass", "ok", "green", "verified", "likely"] {
        assert!(!words.contains(&forbidden), "forbidden label: {forbidden}");
    }
}

pub fn event(message: &str) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: message.to_owned(),
        source: "adversarial".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    }
}
