use std::fmt;

use crate::contracts::session::SessionState;

/// Errors are closed and deterministic so surfaces can map them without parsing
/// implementation-specific diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReproError {
    InvalidSessionId,
    InvalidArtifactId,
    NoFailureEvent,
    Tainted(SessionState),
    ArtifactProvenanceRejected,
    InvalidCommandBoundary,
    CommandRejected(String),
    InvalidSignature,
    InvalidGeneratedPath,
    GeneratedFileTooLarge,
    InvalidDdmin,
    DdminInputTooLarge,
    DdminLimitsInvalid,
    DdminBudgetExhausted,
    DdminDidNotReproduce,
    DdminOracleFailed(String),
    InvalidBisectPath(String),
    InvalidBisectRevision,
    ArtifactDerivedRevision,
    BisectScriptInsideRepository,
    MissingFixCommand,
    InvalidConditions,
    InvalidRunRecord(String),
    RunnerFailed(String),
    SerializationFailed,
}

impl fmt::Display for ReproError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSessionId => formatter.write_str("session id must not be empty"),
            Self::InvalidArtifactId => formatter.write_str("artifact id must not be empty"),
            Self::NoFailureEvent => formatter.write_str("no failure event was supplied"),
            Self::Tainted(_) => {
                formatter.write_str("artifact injection signals require a fresh session")
            }
            Self::ArtifactProvenanceRejected => {
                formatter.write_str("artifact command provenance is rejected")
            }
            Self::InvalidCommandBoundary => {
                formatter.write_str("command boundary shape is invalid")
            }
            Self::CommandRejected(reason) => {
                write!(formatter, "command was rejected: {reason}")
            }
            Self::InvalidSignature => formatter.write_str("failure signature is invalid"),
            Self::InvalidGeneratedPath => {
                formatter.write_str("generated path is not a contained relative path")
            }
            Self::GeneratedFileTooLarge => {
                formatter.write_str("generated file exceeds the frozen limit")
            }
            Self::InvalidDdmin => formatter.write_str("ddmin record is invalid"),
            Self::DdminInputTooLarge => formatter.write_str("ddmin input exceeds the frozen limit"),
            Self::DdminLimitsInvalid => formatter.write_str("ddmin limits are invalid"),
            Self::DdminBudgetExhausted => {
                formatter.write_str("ddmin reached its deterministic budget")
            }
            Self::DdminDidNotReproduce => {
                formatter.write_str("ddmin input did not reproduce the failure")
            }
            Self::DdminOracleFailed(reason) => {
                write!(formatter, "ddmin oracle failed: {reason}")
            }
            Self::InvalidBisectPath(label) => {
                write!(formatter, "bisect {label} must be an absolute path")
            }
            Self::InvalidBisectRevision => {
                formatter.write_str("bisect revisions must be immutable commit hashes")
            }
            Self::ArtifactDerivedRevision => {
                formatter.write_str("artifact-derived bisect revisions are rejected")
            }
            Self::BisectScriptInsideRepository => {
                formatter.write_str("bisect script must be outside the repository and worktree")
            }
            Self::MissingFixCommand => {
                formatter.write_str("a fix command is required for red/green proof planning")
            }
            Self::InvalidConditions => formatter.write_str("proof conditions are invalid"),
            Self::InvalidRunRecord(reason) => {
                write!(formatter, "run record is invalid: {reason}")
            }
            Self::RunnerFailed(reason) => write!(formatter, "check runner failed: {reason}"),
            Self::SerializationFailed => formatter.write_str("canonical JSON serialization failed"),
        }
    }
}

impl std::error::Error for ReproError {}
