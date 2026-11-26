#![forbid(unsafe_code)]

//! Frozen CLI command names and process exit codes.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CliCommand {
    Detect,
    Ingest,
    Inspect,
    Validate,
    Brief,
    Repro,
    Verify,
    Gate,
    Run,
    Mcp,
    Setup,
    Doctor,
    Config,
}

impl CliCommand {
    pub const ALL: [Self; 13] = [
        Self::Detect,
        Self::Ingest,
        Self::Inspect,
        Self::Validate,
        Self::Brief,
        Self::Repro,
        Self::Verify,
        Self::Gate,
        Self::Run,
        Self::Mcp,
        Self::Setup,
        Self::Doctor,
        Self::Config,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detect => "detect",
            Self::Ingest => "ingest",
            Self::Inspect => "inspect",
            Self::Validate => "validate",
            Self::Brief => "brief",
            Self::Repro => "repro",
            Self::Verify => "verify",
            Self::Gate => "gate",
            Self::Run => "run",
            Self::Mcp => "mcp",
            Self::Setup => "setup",
            Self::Doctor => "doctor",
            Self::Config => "config",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CliExitCode {
    #[serde(rename = "0")]
    Completed,
    #[serde(rename = "1")]
    Error,
    #[serde(rename = "2")]
    RefusedOrBlocked,
    #[serde(rename = "3")]
    NeedsInput,
    #[serde(rename = "4")]
    Unsupported,
}

impl CliExitCode {
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Completed => 0,
            Self::Error => 1,
            Self::RefusedOrBlocked => 2,
            Self::NeedsInput => 3,
            Self::Unsupported => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    ClaudeCode,
    Codex,
    GeminiCli,
    Opencode,
}
