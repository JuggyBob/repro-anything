#![forbid(unsafe_code)]

//! Deterministic, non-executing reproduction foundations.
//!
//! Process execution is deliberately absent from this module. Callers inject a
//! [`proof::CheckRunner`] whose implementation owns the closed runner catalogue,
//! absolute-path resolution, environment sanitization, containment, and caps.

pub mod bisect;
pub mod ddmin;
pub mod error;
pub mod generate;
pub mod hash;
pub mod proof;
pub mod signature;
pub mod spec;

pub use bisect::{BisectPlan, BisectRequest, RevisionPin, plan_bisect, revision_from_boundary};
pub use ddmin::{DdminLimits, DdminOracle, DdminOutcome, minimize};
pub use error::ReproError;
pub use generate::failing_test_file;
pub use proof::{
    CheckObservation, CheckRequest, CheckRunner, ExecutionConditions, PlannedRun,
    ProofConditionsInput, ProofPhase, ProofPlan, execute_proof, plan_proof,
};
pub use signature::{
    FailureObservation, SignatureExtraction, extract_signature, match_failure,
    match_failure_output, signature_from_output,
};
pub use spec::{CommandPolicy, ReproRequest, build_repro_spec, command_from_boundary};

/// Default number of repeated observations required for each proof phase.
pub const REPEATS_PER_PHASE: u8 = 3;
/// Frozen per-runner timeout in seconds.
pub const RUN_TIMEOUT_SECONDS: u32 = 120;
/// Frozen hard total proof timeout in seconds.
pub const HARD_TOTAL_SECONDS: u32 = 600;
/// Frozen process-spawn ceiling.
pub const MAX_SPAWNS: u32 = 20;
/// Frozen emitted-output ceiling in bytes.
pub const MAX_EMITTED_BYTES: usize = 8 * 1024;
/// Upper bound for one generated source file.
pub const MAX_GENERATED_FILE_BYTES: usize = 1024 * 1024;
