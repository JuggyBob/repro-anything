#![forbid(unsafe_code)]

//! Closed, data-free CLI error codes and their frozen exit-code mapping.
//!
//! No variant carries artifact text, a path, an environment value, or a
//! program. Every detail string is a fixed lowercase code so JSON and text
//! output stay deterministic and never leak untrusted data.

use crate::contracts::status::Verdict;
use crate::core::error::PipelineError;
use crate::security::SecurityError;

/// Every refusal is reported with a canonical verdict and one of the five
/// frozen process exit codes (`contracts/cli-contract.json` §exitCodes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Usage, configuration, path containment, provenance, runner, taint, or
    /// budget refusal: canonical `BLOCKED`, exit 2.
    Refused(&'static str),
    /// canonical `ERROR`, exit 1.
    Error(&'static str),
    /// canonical `NEEDS_INPUT`, exit 3.
    NeedsInput(&'static str),
    /// canonical `UNSUPPORTED`, exit 4.
    Unsupported(&'static str),
}

impl CliError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Refused(code)
            | Self::Error(code)
            | Self::NeedsInput(code)
            | Self::Unsupported(code) => code,
        }
    }

    #[must_use]
    pub const fn verdict(self) -> Verdict {
        match self {
            Self::Refused(_) => Verdict::Blocked,
            Self::Error(_) => Verdict::Error,
            Self::NeedsInput(_) => Verdict::NeedsInput,
            Self::Unsupported(_) => Verdict::Unsupported,
        }
    }

    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Error(_) => 1,
            Self::Refused(_) => 2,
            Self::NeedsInput(_) => 3,
            Self::Unsupported(_) => 4,
        }
    }

    /// Map a wired-pipeline refusal to the same frozen exit codes. No artifact
    /// text or path is carried in the resulting code.
    // TEMPORARY (DECISION-098): the env-gated debug below exists only to expose
    // the inner PipelineError variant in a GitHub diagnostic. It MUST be
    // removed in the same cycle as the final fix, together with the temporary
    // workflow diagnostic step. Default behaviour is byte-identical.
    #[must_use]
    pub fn from_pipeline(error: &PipelineError) -> Self {
        match error {
            PipelineError::TaintBlocked => Self::Refused("taint_blocked"),
            PipelineError::UnsupportedArtifact => Self::Unsupported("unsupported_artifact"),
            PipelineError::NeedsInput => Self::NeedsInput("needs_input"),
            PipelineError::ArtifactTooLarge => Self::Refused("artifact_too_large"),
            PipelineError::InvalidConfig => Self::Refused("invalid_configuration"),
            PipelineError::SpawnBudgetExceeded => Self::Refused("budget_exceeded"),
            other => {
                if std::env::var("REPRO_DEBUG_PIPELINE").as_deref() == Ok("1") {
                    eprintln!("REPRO_PIPELINE_ERROR_DEBUG={other:?}");
                }
                Self::Error("pipeline_failure")
            }
        }
    }

    /// Map a runtime security refusal without ever carrying its payload.
    #[must_use]
    pub const fn from_security(error: &SecurityError) -> Self {
        match error {
            SecurityError::Io(_) => Self::Error("contained_io_failure"),
            SecurityError::PathRejected(_) => Self::Refused("path_rejected"),
            SecurityError::TaintBlocked => Self::Refused("taint_blocked"),
            SecurityError::InvalidProvenance => Self::Refused("provenance_rejected"),
            SecurityError::ForbiddenRunner => Self::Refused("runner_not_in_catalogue"),
            SecurityError::ShellProgram => Self::Refused("shell_program_rejected"),
            SecurityError::BudgetExceeded => Self::Refused("budget_exceeded"),
            SecurityError::Timeout => Self::Refused("runner_timeout"),
            SecurityError::ManifestMismatch => Self::Refused("manifest_mismatch"),
            SecurityError::InvalidConfiguration => Self::Refused("invalid_configuration"),
            SecurityError::LimitExceeded => Self::Refused("frozen_limit_hit"),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}
