#![forbid(unsafe_code)]

//! Single fail-closed error type for every runtime control.
//!
//! No variant carries artifact-derived text as an executable path or program.
//! Messages are fixed, deterministic strings so they can be logged safely.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityError {
    /// A path-valued CLI/MCP argument or archive entry was rejected.
    PathRejected(&'static str),
    /// A filesystem operation through the capability root failed.
    Io(String),
    /// Injection signals are present: verdict BLOCKED, never authorization.
    TaintBlocked,
    /// `artifact` provenance (or any non template/caller value) was rejected.
    InvalidProvenance,
    /// Runner not present in the closed catalogue.
    ForbiddenRunner,
    /// A shell, evaluator, or interpreter program was requested.
    ShellProgram,
    /// A spawn, byte, or total-time budget was exceeded.
    BudgetExceeded,
    /// A runner exceeded its frozen timeout.
    Timeout,
    /// Full tool-definition digest did not match the embedded frozen digest.
    ManifestMismatch,
    /// A configuration value would relax a frozen invariant.
    InvalidConfiguration,
    /// A frozen byte/token/entry limit was hit (`truncated:true` + warning).
    LimitExceeded,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathRejected(reason) => write!(f, "path rejected: {reason}"),
            Self::Io(detail) => write!(f, "contained filesystem operation failed: {detail}"),
            Self::TaintBlocked => write!(
                f,
                "taint_blocked: requires fresh session; no approval token is minted or accepted"
            ),
            Self::InvalidProvenance => write!(
                f,
                "commandProvenance must be template or caller; artifact provenance is rejected"
            ),
            Self::ForbiddenRunner => write!(f, "runner is not in the closed catalogue"),
            Self::ShellProgram => write!(f, "shell, eval, or interpreter program rejected"),
            Self::BudgetExceeded => write!(f, "frozen execution budget exceeded"),
            Self::Timeout => write!(f, "runner exceeded frozen timeout"),
            Self::ManifestMismatch => write!(f, "full tool-definition digest mismatch"),
            Self::InvalidConfiguration => write!(f, "configuration would relax a frozen invariant"),
            Self::LimitExceeded => write!(f, "frozen limit hit; truncated with ParseWarning"),
        }
    }
}

impl std::error::Error for SecurityError {}

impl From<std::io::Error> for SecurityError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

pub type SecurityResult<T> = Result<T, SecurityError>;
