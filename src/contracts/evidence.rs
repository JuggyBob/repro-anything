#![forbid(unsafe_code)]

//! Command evidence, execution records, and final-report shape.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::{
    repro::CommandSpec,
    status::{InternalCheckStatus, Verdict},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandEvidence {
    pub command: String,
    pub exit_code: i32,
    pub log_path: String,
    pub log_bytes: u64,
    pub log_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub runner_absolute_path: String,
    pub argv: Vec<String>,
    /// Environment key names only, never values.
    pub environment_keys: Vec<String>,
    pub timeout_seconds: u32,
    pub spawn_index: u32,
    pub captured_sha256: String,
    pub emitted_stdout: String,
    pub emitted_stderr: String,
    pub truncated: bool,
    pub internal_status: InternalCheckStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidence {
    pub session_id: String,
    pub check_command: CommandSpec,
    #[serde(default)]
    pub fix_command: Option<CommandSpec>,
    pub red_runs: Vec<RunRecord>,
    pub green_runs: Vec<RunRecord>,
    pub conditions_sha256: String,
    pub verdict: Verdict,
    #[serde(default)]
    pub unknowns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HumanPrerequisite {
    pub status: Verdict,
    pub runbook: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub contract_version: String,
    pub canonical_status: Verdict,
    pub built: Vec<String>,
    pub verification: Vec<CommandEvidence>,
    pub clean_copy: Option<serde_json::Value>,
    pub limitations: Vec<String>,
    pub unsupported_kinds: Vec<String>,
    pub human_prerequisites: Vec<HumanPrerequisite>,
    pub bugs: Vec<String>,
}
