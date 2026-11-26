#![forbid(unsafe_code)]

//! Frozen MCP envelope types and the complete sixteen-tool roster.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const EXPECTED_TOOL_COUNT: usize = 16;
pub const MCP_ROSTER_COMPLETE: bool = true;
pub const TOOL_DEFINITIONS_SHA256: &str =
    "abaf64ea7bb0b97a8f5d3a9d9d61029e8b60622fc03419f93d47f2fb251d4621";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolName {
    DetectArtifact,
    IngestArtifact,
    InspectArtifact,
    ValidateArtifact,
    CreateBrief,
    CreateRepro,
    VerifyRepro,
    GateSession,
    RunCheck,
    GetSession,
    ListSessions,
    SessionStatus,
    GetSpan,
    ExportIssue,
    SetupHarness,
    Doctor,
}

impl ToolName {
    pub const ALL: [Self; EXPECTED_TOOL_COUNT] = [
        Self::DetectArtifact,
        Self::IngestArtifact,
        Self::InspectArtifact,
        Self::ValidateArtifact,
        Self::CreateBrief,
        Self::CreateRepro,
        Self::VerifyRepro,
        Self::GateSession,
        Self::RunCheck,
        Self::GetSession,
        Self::ListSessions,
        Self::SessionStatus,
        Self::GetSpan,
        Self::ExportIssue,
        Self::SetupHarness,
        Self::Doctor,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DetectArtifact => "detect_artifact",
            Self::IngestArtifact => "ingest_artifact",
            Self::InspectArtifact => "inspect_artifact",
            Self::ValidateArtifact => "validate_artifact",
            Self::CreateBrief => "create_brief",
            Self::CreateRepro => "create_repro",
            Self::VerifyRepro => "verify_repro",
            Self::GateSession => "gate_session",
            Self::RunCheck => "run_check",
            Self::GetSession => "get_session",
            Self::ListSessions => "list_sessions",
            Self::SessionStatus => "session_status",
            Self::GetSpan => "get_span",
            Self::ExportIssue => "export_issue",
            Self::SetupHarness => "setup_harness",
            Self::Doctor => "doctor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolEra {
    Modern,
    Legacy,
}

impl ProtocolEra {
    #[must_use]
    pub const fn version(self) -> &'static str {
        match self {
            Self::Modern => "2026-07-28",
            Self::Legacy => "2025-11-25",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolAnnotations {
    #[serde(default)]
    pub title: Option<String>,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolDefinition {
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub output_schema: Option<serde_json::Value>,
    pub annotations: ToolAnnotations,
    #[serde(default)]
    pub icons: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub meta: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultType {
    Complete,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpToolResult {
    pub result_type: ResultType,
    pub content: Vec<serde_json::Value>,
    pub structured_content: Option<serde_json::Value>,
    pub is_error: bool,
    #[serde(default)]
    pub meta: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactInput {
    pub data_base64: String,
    #[serde(default)]
    pub adapter: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorEnvelope {
    pub code: i32,
    pub message: String,
    pub retryable: bool,
    pub details: serde_json::Value,
}

pub const RESOURCE_URIS: [&str; 4] = [
    "repro://session/{sessionId}/brief",
    "repro://session/{sessionId}/repro",
    "repro://session/{sessionId}/proof",
    "repro://session/{sessionId}/report",
];

pub const PROMPT_NAMES: [&str; 3] = ["repro.triage", "repro.explain", "repro.fix"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceDefinition {
    pub name: String,
    pub uri: String,
    pub mime_type: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceTemplate {
    pub uri_template: String,
    pub name: String,
    pub mime_type: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromptArgument {
    pub name: String,
    pub required: bool,
    pub schema: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromptDefinition {
    pub name: String,
    pub description: String,
    pub arguments: Vec<PromptArgument>,
}
