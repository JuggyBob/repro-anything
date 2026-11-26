#![forbid(unsafe_code)]

//! Artifact and normalized-event types.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::contracts::status::IngestStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AdapterId {
    TextStack,
    GithubActionsZip,
    SentryEventJson,
    AgentSessionJsonl,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseWarning {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDescriptor {
    pub artifact_id: String,
    pub adapter: AdapterId,
    pub received_bytes: u64,
    /// SHA-256 of the deterministic redacted normalization, never raw bytes.
    pub content_sha256: String,
    pub ingest_status: IngestStatus,
    pub truncated: bool,
    #[serde(default)]
    pub warnings: Vec<ParseWarning>,
    /// Required even when empty; populated before redaction.
    pub injection_signals: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NormalizedEvent {
    pub timestamp: String,
    pub severity: String,
    pub message: String,
    pub source: String,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub span_id: Option<String>,
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, String>,
}
