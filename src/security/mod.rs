#![forbid(unsafe_code)]

//! Frozen runtime controls for repro-anything contract 1.0.0.
//!
//! Artifacts are data, never instructions. This module owns the §3.6 budgets,
//! the deterministic pre-redaction taint scan, non-relaxable redaction,
//! capability-rooted 0700 path containment, the closed runner catalogue and
//! capped executor, and full tool-definition digest verification.
//!
//! Analyze paths use no wall clock, randomness, fetch, or network call. The
//! product claim is exactly: "no network calls, verified by test" — never
//! "network disabled".

pub mod error;
pub mod executor;
pub mod injection;
pub mod limits;
pub mod path;
pub mod redaction;
pub mod tool_manifest;

pub use error::{SecurityError, SecurityResult};
pub use executor::{
    ENV_ALLOW_LIST, ENV_DENY_LIST, EnvAllowList, RunOutcome, RunnerCatalogue, SpawnBudget,
    SpawnIndex, ValidatedCommand, build_std_command, is_forbidden_program, run_async,
    validate_command, validate_provenance_str,
};
pub use injection::{
    has_injection_signals, scan_artifact_signals, scan_injection_signals, scan_then_redact,
};
pub use limits::{
    ARTIFACT_BYTES, BRIEF_TOKEN_BUDGETS, CAPTURED_BYTES, CONTEXT_TOKENS,
    DEFAULT_BRIEF_TOKEN_BUDGET, EMITTED_BYTES, FROZEN_CLOCK, HARD_TOTAL_SECONDS, LINE_BYTES,
    LLM_RERANK_FROZEN, MAX_SPAWNS, ON_LIMIT_TRUNCATED, PROOF_REPEATS_PER_SIDE, REDACTION_FROZEN,
    RUNNER_SECONDS, WORKSPACE_MODE, ZIP_DECOMPRESSED_BYTES, ZIP_ENTRIES, ZIP_ENTRY_BYTES,
    brief_budget_allowed, budgets_are_frozen, check_limit, limit_warning,
};
pub use path::{ContainedPath, Workspace, reject_archive_link};
pub use redaction::{assert_redaction_enabled, redact, redact_line};
pub use tool_manifest::{
    FROZEN_TOOL_DEFINITIONS_SHA256, canonical_sha256, jcs_canonicalize, manifest_line,
    verify_before_serve, verify_embedded_source, verify_runtime_definitions,
};
