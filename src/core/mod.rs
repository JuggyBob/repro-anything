#![forbid(unsafe_code)]

//! Deterministic orchestration ports and session transitions.
//!
//! This module depends only on the frozen contract types. Concrete adapters,
//! digesting, reproduction, proof execution, and capability-rooted storage are
//! supplied by their owning modules after integration.

pub mod error;
pub mod pipeline;
pub mod ports;
pub mod session;
pub mod validation;
pub mod wiring;

pub use error::PipelineError;
pub use pipeline::{Pipeline, PipelineOutcome};
pub use ports::{
    DigestInput, DigestOutput, DigestPort, IngestInput, IngestOutput, IngestPort, ProofInput,
    ProofOutput, ProofPort, ReproInput, ReproOutput, ReproPort, StateStore,
};
pub use session::{PipelineStage, SessionSnapshot};
pub use validation::{
    BRIEF_TOKEN_BUDGETS, CAPTURED_BYTES, CONTEXT_TOKENS, EMITTED_BYTES, HARD_TOTAL_SECONDS,
    MAX_SPAWNS, PROOF_REPEATS_PER_SIDE, RUNNER_SECONDS, WORKSPACE_MODE,
};
pub use wiring::{
    CARGO_NEXTEST_TEMPLATE, CARGO_TEST_TEMPLATE, DefaultDigestPort, DefaultIngestPort,
    DefaultProofPort, DefaultReproPort, DefaultStateStore, PINNED_TEST_RUNNER_TEMPLATE,
    WiredPipeline, Wiring, WiringPorts, new_state_store, runner_catalogue, wired_runtime,
    workspace_state_store,
};
