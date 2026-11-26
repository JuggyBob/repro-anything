#![forbid(unsafe_code)]

//! Closed, data-free orchestration error codes.

use std::fmt;

use crate::contracts::status::Verdict;

/// Errors contain no artifact text, paths, environment values, or secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineError {
    InvalidArtifact,
    InvalidDescriptor,
    InvalidEvent,
    ArtifactTooLarge,
    InvalidConfig,
    TaintBlocked,
    UnsupportedArtifact,
    NeedsInput,
    InvalidStage,
    InvalidDigest,
    BriefBudgetExceeded,
    InvalidRepro,
    InvalidProof,
    ConditionsMismatch,
    SpawnBudgetExceeded,
    StoreFailure,
    PoisonedStore,
}

impl PipelineError {
    /// Maps every refusal to the frozen canonical status vocabulary.
    #[must_use]
    pub const fn verdict(self) -> Verdict {
        match self {
            Self::TaintBlocked => Verdict::Blocked,
            Self::UnsupportedArtifact => Verdict::Unsupported,
            Self::NeedsInput => Verdict::NeedsInput,
            Self::ArtifactTooLarge | Self::InvalidConfig => Verdict::Blocked,
            Self::InvalidArtifact
            | Self::InvalidDescriptor
            | Self::InvalidEvent
            | Self::InvalidStage
            | Self::InvalidDigest
            | Self::BriefBudgetExceeded
            | Self::InvalidRepro
            | Self::InvalidProof
            | Self::ConditionsMismatch
            | Self::SpawnBudgetExceeded
            | Self::StoreFailure
            | Self::PoisonedStore => Verdict::Error,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidArtifact => "invalid_artifact",
            Self::InvalidDescriptor => "invalid_descriptor",
            Self::InvalidEvent => "invalid_event",
            Self::ArtifactTooLarge => "artifact_too_large",
            Self::InvalidConfig => "invalid_config",
            Self::TaintBlocked => "taint_blocked",
            Self::UnsupportedArtifact => "unsupported_artifact",
            Self::NeedsInput => "needs_input",
            Self::InvalidStage => "invalid_stage",
            Self::InvalidDigest => "invalid_digest",
            Self::BriefBudgetExceeded => "brief_budget_exceeded",
            Self::InvalidRepro => "invalid_repro",
            Self::InvalidProof => "invalid_proof",
            Self::ConditionsMismatch => "conditions_mismatch",
            Self::SpawnBudgetExceeded => "spawn_budget_exceeded",
            Self::StoreFailure => "store_failure",
            Self::PoisonedStore => "poisoned_store",
        }
    }
}

impl fmt::Display for PipelineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for PipelineError {}
