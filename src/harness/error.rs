#![forbid(unsafe_code)]

//! Closed, deterministic error set for the structured proof harness.
//!
//! Surfaces map these variants without parsing implementation diagnostics.

use std::fmt;

/// Identifies which integrity guard detected drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardKind {
    Artifact,
    ReproSpec,
    GeneratedTest,
    Conditions,
}

impl GuardKind {
    /// Stable machine label used in reasons and evidence.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::ReproSpec => "repro-spec",
            Self::GeneratedTest => "generated-test",
            Self::Conditions => "conditions",
        }
    }
}

/// All harness failures. No variant carries wall-clock, random, or process data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HarnessError {
    HashMismatch {
        guard: GuardKind,
        expected: String,
        actual: String,
    },
    InvalidSha256(String),
    InvalidContractVersion,
    SerializationFailed,
    EvidenceSchema(String),
    GateRejected(String),
    ReproFailed(String),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashMismatch {
                guard,
                expected,
                actual,
            } => write!(
                formatter,
                "{} hash guard drifted: expected {expected}, observed {actual}",
                guard.label()
            ),
            Self::InvalidSha256(value) => write!(formatter, "invalid SHA-256 value: {value}"),
            Self::InvalidContractVersion => {
                formatter.write_str("contract version is not the frozen 1.0.0")
            }
            Self::SerializationFailed => formatter.write_str("canonical serialization failed"),
            Self::EvidenceSchema(reason) => write!(formatter, "evidence schema: {reason}"),
            Self::GateRejected(reason) => write!(formatter, "gate rejected: {reason}"),
            Self::ReproFailed(reason) => write!(formatter, "repro foundation failed: {reason}"),
        }
    }
}

impl std::error::Error for HarnessError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_labels_are_stable() {
        assert_eq!(GuardKind::Artifact.label(), "artifact");
        assert_eq!(GuardKind::ReproSpec.label(), "repro-spec");
        assert_eq!(GuardKind::GeneratedTest.label(), "generated-test");
        assert_eq!(GuardKind::Conditions.label(), "conditions");
    }
}
