#![forbid(unsafe_code)]

//! Frozen §3.6 budgets and the single deterministic clock for analyze paths.
//!
//! Values are the machine-readable authority in `contracts/budgets.json`.
//! No function here relaxes a limit; every limit hit sets `truncated:true` and
//! emits a `ParseWarning`.

use crate::contracts::model::ParseWarning;

/// 25 MiB raw artifact cap.
pub const ARTIFACT_BYTES: u64 = 26_214_400;
/// 100 MiB decompressed ZIP cap.
pub const ZIP_DECOMPRESSED_BYTES: u64 = 104_857_600;
/// 8 MiB per ZIP entry.
pub const ZIP_ENTRY_BYTES: u64 = 8_388_608;
/// At most 500 ZIP entries.
pub const ZIP_ENTRIES: u64 = 500;
/// 16 KiB per normalized line.
pub const LINE_BYTES: u64 = 16_384;
/// Accepted brief token budgets.
pub const BRIEF_TOKEN_BUDGETS: [u32; 3] = [1000, 4000, 8000];
/// Default brief token budget.
pub const DEFAULT_BRIEF_TOKEN_BUDGET: u32 = 4000;
/// Fixed context token budget (not configurable).
pub const CONTEXT_TOKENS: u32 = 8000;
/// 1 MiB captured stdout/stderr cap.
pub const CAPTURED_BYTES: u64 = 1_048_576;
/// 8 KiB emitted stdout/stderr cap.
pub const EMITTED_BYTES: u64 = 8192;
/// 120 s per runner invocation.
pub const RUNNER_SECONDS: u64 = 120;
/// 600 s hard total execution budget.
pub const HARD_TOTAL_SECONDS: u64 = 600;
/// At most 20 spawns per proof/session.
pub const MAX_SPAWNS: u32 = 20;
/// Workspace directory mode; 0700 advisory on Windows.
pub const WORKSPACE_MODE: u32 = 0o700;
/// Three red and three green runs by default.
pub const PROOF_REPEATS_PER_SIDE: u32 = 3;
/// Analyze paths never read the wall clock; this is the only timestamp used.
pub const FROZEN_CLOCK: &str = "1970-01-01T00:00:00Z";
/// Redaction is a frozen invariant and cannot be disabled.
pub const REDACTION_FROZEN: bool = true;
/// LLM reranking is a frozen invariant and cannot be enabled.
pub const LLM_RERANK_FROZEN: bool = false;
/// A limit hit always reports `truncated:true`.
pub const ON_LIMIT_TRUNCATED: bool = true;

/// Outcome of comparing an observed size/count against a frozen limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitOutcome {
    Within,
    Hit { limit: u64 },
}

/// Deterministic, allocation-light limit check used by adapters and executor.
#[must_use]
pub const fn check_limit(observed: u64, limit: u64) -> LimitOutcome {
    if observed > limit {
        LimitOutcome::Hit { limit }
    } else {
        LimitOutcome::Within
    }
}

/// Frozen `ParseWarning` for a hit limit. `limit` is `None` for non-numeric caps.
#[must_use]
pub fn limit_warning(code: &'static str, limit: Option<u64>) -> ParseWarning {
    ParseWarning {
        code: code.to_owned(),
        message: format!("frozen limit reached: {code}; output truncated"),
        limit,
    }
}

/// True only for the three accepted brief budgets.
#[must_use]
pub const fn brief_budget_allowed(value: u32) -> bool {
    matches!(value, 1000 | 4000 | 8000)
}

/// Every budget constant matches `contracts/budgets.json` at contract 1.0.0.
#[must_use]
pub const fn budgets_are_frozen() -> bool {
    ARTIFACT_BYTES == 26_214_400
        && ZIP_DECOMPRESSED_BYTES == 104_857_600
        && ZIP_ENTRY_BYTES == 8_388_608
        && ZIP_ENTRIES == 500
        && LINE_BYTES == 16_384
        && DEFAULT_BRIEF_TOKEN_BUDGET == 4000
        && CONTEXT_TOKENS == 8000
        && CAPTURED_BYTES == 1_048_576
        && EMITTED_BYTES == 8192
        && RUNNER_SECONDS == 120
        && HARD_TOTAL_SECONDS == 600
        && MAX_SPAWNS == 20
        && WORKSPACE_MODE == 0o700
        && PROOF_REPEATS_PER_SIDE == 3
}
