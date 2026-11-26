#![forbid(unsafe_code)]

//! Deterministic reproduction specification and closed command provenance.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerKind {
    CargoTest,
    CargoNextest,
    PinnedTestRunner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandProvenance {
    Template,
    Caller,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    pub runner: RunnerKind,
    pub argv: Vec<String>,
    pub command_provenance: CommandProvenance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FailureSignature {
    #[serde(default)]
    pub exception_type: Option<String>,
    pub normalized_message: String,
    #[serde(default)]
    pub stack_frames: Vec<String>,
    pub stable_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratedFile {
    /// Contained relative path only.
    pub path: String,
    /// Artifact strings occur only as JSON-escaped literals.
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ddmin {
    pub bounded: bool,
    pub input_sha256: String,
    pub output_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Bisect {
    pub detached_worktree: bool,
    pub hooks_disabled: bool,
    pub network_disabled: bool,
    pub script_outside_worktree: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReproSpec {
    pub contract_version: String,
    pub session_id: String,
    pub artifact_id: String,
    pub signature: FailureSignature,
    pub check_command: CommandSpec,
    #[serde(default)]
    pub fix_command: Option<CommandSpec>,
    #[serde(default)]
    pub generated_files: Vec<GeneratedFile>,
    #[serde(default)]
    pub ddmin: Option<Ddmin>,
    #[serde(default)]
    pub bisect: Option<Bisect>,
    #[serde(default)]
    pub unknowns: Vec<String>,
}
