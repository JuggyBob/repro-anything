#![forbid(unsafe_code)]

//! Structured proof harness foundations for repro-anything 1.0.0.
//!
//! This module provides: hash guards for artifact, reproduction specification,
//! generated test, and immutable conditions; evidence JSON matching the frozen
//! schema; deterministic Markdown, SVG, and SARIF renderers; and gate
//! evaluation using only the canonical status vocabulary. Execution is always
//! delegated to a caller-injected [`crate::repro::proof::CheckRunner`]; this
//! crate never spawns a process, opens a socket, reads a clock, or uses
//! randomness.

pub mod error;
pub mod evidence;
pub mod gate;
pub mod hash;
pub mod proof;
pub mod render;

#[cfg(test)]
mod testing;

pub use error::{GuardKind, HarnessError};
pub use evidence::{evidence_document, evidence_json_bytes, validate_evidence_document};
pub use gate::{GateDecision, GateInput, canonical_label, evaluate_gate, is_forbidden_user_label};
pub use hash::{
    HashGuards, canonical_json_sha256, guard_artifact, guard_conditions, guard_generated_test,
    guard_repro_spec, is_sha256_hex, sha256_hex,
};
pub use proof::{GuardedProofRequest, ProofOutcome, execute_guarded_proof};
pub use render::{render_markdown, render_sarif, render_svg};

/// Frozen contract version used by every harness decision.
pub const HARNESS_CONTRACT_VERSION: &str = crate::contracts::CONTRACT_VERSION;

/// Number of observations required in each proof phase.
pub const RED_REPEATS: u8 = 3;
/// Number of observations required in each proof phase.
pub const GREEN_REPEATS: u8 = 3;
