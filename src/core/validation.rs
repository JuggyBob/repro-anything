#![forbid(unsafe_code)]

//! Deterministic validation and frozen budget constants.

use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::contracts::config::Config;
use crate::contracts::digest::ANALYZE_CLOCK;
use crate::contracts::evidence::{ExecutionEvidence, RunRecord};
use crate::contracts::model::{ArtifactDescriptor, NormalizedEvent};
use crate::contracts::repro::{CommandSpec, Ddmin, ReproSpec, RunnerKind};
use crate::contracts::status::{InternalCheckStatus, Verdict};

use crate::core::error::PipelineError;
use crate::repro::CommandPolicy;
use crate::repro::error::ReproError;
use crate::repro::proof::{ProofConditionsInput, ProofPhase, ProofPlan, plan_proof};

pub const ARTIFACT_BYTES: u64 = 25 * 1024 * 1024;
pub const ZIP_DECOMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
pub const ZIP_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
pub const ZIP_ENTRIES: u64 = 500;
pub const LINE_BYTES: u64 = 16 * 1024;
pub const BRIEF_TOKEN_BUDGETS: [u32; 3] = [1000, 4000, 8000];
pub const CONTEXT_TOKENS: u32 = 8000;
pub const CAPTURED_BYTES: u64 = 1024 * 1024;
pub const EMITTED_BYTES: usize = 8 * 1024;
pub const RUNNER_SECONDS: u32 = 120;
pub const HARD_TOTAL_SECONDS: u32 = 600;
pub const MAX_SPAWNS: u32 = 20;
pub const WORKSPACE_MODE: u32 = 0o700;
pub const PROOF_REPEATS_PER_SIDE: usize = 3;

#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn sha256_json<T: Serialize>(value: &T) -> Result<String, PipelineError> {
    let bytes = serde_json::to_vec(value).map_err(|_| PipelineError::InvalidProof)?;
    Ok(sha256_bytes(&bytes))
}

#[must_use]
pub fn canonicalize_unknowns(unknowns: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut values: Vec<String> = unknowns
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect();
    values.sort();
    values.dedup();
    values
}

#[must_use]
pub fn is_session_id(value: &str) -> bool {
    value.strip_prefix("ses_").is_some_and(is_sha256_hex)
}

/// Lexical containment check used to build plans; it is not an authorization
/// boundary. Capability-rooted storage must repeat all filesystem checks.
#[must_use]
pub fn is_contained_relative_path(value: &str) -> bool {
    if value.is_empty()
        || value.starts_with('/')
        || value.starts_with('\\')
        || value.contains('\\')
        || value.contains(':')
        || value.ends_with('.')
        || value.ends_with(' ')
        || value
            .chars()
            .any(|character| character.is_control() || character == '\u{7f}')
    {
        return false;
    }

    value.split('/').all(|component| {
        !component.is_empty()
            && component != "."
            && component != ".."
            && !component.ends_with('.')
            && !component.ends_with(' ')
            && !is_windows_device_name(component)
    })
}

fn is_windows_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn validate_config(config: &Config) -> Result<(), PipelineError> {
    if config.is_valid() {
        Ok(())
    } else {
        Err(PipelineError::InvalidConfig)
    }
}

pub fn validate_descriptor(descriptor: &ArtifactDescriptor) -> Result<(), PipelineError> {
    if descriptor.artifact_id.is_empty()
        || descriptor.received_bytes > ARTIFACT_BYTES
        || !is_sha256_hex(&descriptor.content_sha256)
        || descriptor
            .injection_signals
            .iter()
            .any(|signal| signal.trim().is_empty())
        || descriptor
            .warnings
            .iter()
            .any(|warning| warning.code.is_empty() || warning.message.len() > EMITTED_BYTES)
    {
        return Err(PipelineError::InvalidDescriptor);
    }
    Ok(())
}

pub fn validate_event(event: &NormalizedEvent) -> Result<(), PipelineError> {
    if event.timestamp != ANALYZE_CLOCK
        || event.severity.is_empty()
        || event.source.is_empty()
        || event.message.len() as u64 > LINE_BYTES
    {
        return Err(PipelineError::InvalidEvent);
    }
    Ok(())
}

pub fn validate_command(command: &CommandSpec) -> Result<(), PipelineError> {
    if command.argv.is_empty() || command.argv.iter().any(String::is_empty) {
        return Err(PipelineError::InvalidRepro);
    }
    Ok(())
}

pub fn validate_repro_spec(spec: &ReproSpec) -> Result<(), PipelineError> {
    if spec.contract_version != crate::contracts::CONTRACT_VERSION
        || !is_session_id(&spec.session_id)
        || spec.artifact_id.is_empty()
        || !is_sha256_hex(&spec.signature.stable_sha256)
    {
        return Err(PipelineError::InvalidRepro);
    }
    validate_command(&spec.check_command)?;
    if let Some(command) = &spec.fix_command {
        validate_command(command)?;
    }
    if let Some(ddmin) = &spec.ddmin {
        validate_ddmin(ddmin)?;
    }
    if let Some(bisect) = &spec.bisect {
        validate_bisect(bisect)?;
    }

    let mut paths = std::collections::BTreeSet::new();
    for file in &spec.generated_files {
        if !is_contained_relative_path(&file.path) || !paths.insert(file.path.as_str()) {
            return Err(PipelineError::InvalidRepro);
        }
    }
    Ok(())
}

fn validate_ddmin(ddmin: &Ddmin) -> Result<(), PipelineError> {
    if ddmin.bounded && is_sha256_hex(&ddmin.input_sha256) && is_sha256_hex(&ddmin.output_sha256) {
        Ok(())
    } else {
        Err(PipelineError::InvalidRepro)
    }
}

fn validate_bisect(bisect: &crate::contracts::repro::Bisect) -> Result<(), PipelineError> {
    if bisect.detached_worktree
        && bisect.hooks_disabled
        && bisect.network_disabled
        && bisect.script_outside_worktree
    {
        Ok(())
    } else {
        Err(PipelineError::InvalidRepro)
    }
}

pub fn validate_run_record(record: &RunRecord) -> Result<(), PipelineError> {
    let runner = Path::new(&record.runner_absolute_path);
    if !runner.is_absolute()
        || is_forbidden_runner(runner)
        || record.argv.is_empty()
        || record.argv.iter().any(String::is_empty)
        || record.timeout_seconds != RUNNER_SECONDS
        || record.spawn_index == 0
        || record.spawn_index > MAX_SPAWNS
        || !is_sha256_hex(&record.captured_sha256)
        || record.emitted_stdout.len() > EMITTED_BYTES
        || record.emitted_stderr.len() > EMITTED_BYTES
        || record.environment_keys.is_empty()
        || record
            .environment_keys
            .first()
            .is_none_or(|key| key != "PATH")
        || record
            .environment_keys
            .iter()
            .any(|key| key.is_empty() || key.contains('=') || key.chars().any(char::is_control))
        || record.environment_keys[1..]
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(PipelineError::InvalidProof);
    }
    Ok(())
}

fn is_forbidden_runner(runner: &Path) -> bool {
    let Some(name) = runner.file_name().and_then(|name| name.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "wscript"
            | "wscript.exe"
            | "cscript"
            | "cscript.exe"
    ) || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".ps1")
}

fn argv_matches(runner: &str, record_argv: &[String], command_argv: &[String]) -> bool {
    record_argv == command_argv
        || (record_argv.len() == command_argv.len() + 1
            && record_argv.first().map(String::as_str) == Some(runner)
            && &record_argv[1..] == command_argv)
}

fn records_share_conditions(records: &[RunRecord], command: &CommandSpec) -> bool {
    let Some(first) = records.first() else {
        return false;
    };
    records.iter().all(|record| {
        record.runner_absolute_path == first.runner_absolute_path
            && record.argv == first.argv
            && record.environment_keys == first.environment_keys
            && record.timeout_seconds == first.timeout_seconds
            && argv_matches(&record.runner_absolute_path, &record.argv, &command.argv)
    })
}

/// Core-side policy adapter: the repro planner still performs its own frozen
/// command-shape check before deriving authoritative conditions.
#[derive(Debug)]
struct CoreCommandPolicy<'a> {
    check_runner: RunnerKind,
    fix_runner: RunnerKind,
    check_runner_absolute_path: &'a str,
    fix_runner_absolute_path: &'a str,
}

impl CommandPolicy for CoreCommandPolicy<'_> {
    fn validate(&self, command: &CommandSpec) -> Result<(), String> {
        validate_command(command).map_err(|error| error.code().to_owned())
    }

    fn resolve_absolute_path(&self, runner: RunnerKind) -> Option<String> {
        if runner == self.check_runner {
            Some(self.check_runner_absolute_path.to_owned())
        } else if runner == self.fix_runner {
            Some(self.fix_runner_absolute_path.to_owned())
        } else {
            None
        }
    }
}

fn authoritative_proof_plan(
    descriptor: &ArtifactDescriptor,
    spec: &ReproSpec,
    evidence: &ExecutionEvidence,
) -> Result<ProofPlan, PipelineError> {
    let first = evidence
        .red_runs
        .first()
        .ok_or(PipelineError::InvalidProof)?;
    let green = evidence
        .green_runs
        .first()
        .ok_or(PipelineError::InvalidProof)?;
    let fix_runner = spec
        .fix_command
        .as_ref()
        .map_or(spec.check_command.runner, |command| command.runner);
    let policy = CoreCommandPolicy {
        check_runner: spec.check_command.runner,
        fix_runner,
        check_runner_absolute_path: &first.runner_absolute_path,
        fix_runner_absolute_path: &green.runner_absolute_path,
    };
    let input = ProofConditionsInput {
        runner_absolute_path: first.runner_absolute_path.clone(),
        environment_keys: first.environment_keys.clone(),
    };
    plan_proof(spec, input, &descriptor.injection_signals, &policy).map_err(|error| match error {
        ReproError::Tainted(_) => PipelineError::TaintBlocked,
        other => {
            // TEMPORARY DECISION-101 observability: remove with the fix. Default
            // behavior is byte-identical when REPRO_DEBUG_PROOF is absent/not "1".
            if std::env::var("REPRO_DEBUG_PROOF").as_deref() == Ok("1") {
                eprintln!("TEMPORARY DECISION-101 ReproError mapped to InvalidProof: {other:?}");
            }
            PipelineError::InvalidProof
        }
    })
}

/// Returns the one authoritative conditions hash emitted by
/// `repro::proof::plan_proof`. Core does not recompute a second storage-level
/// hash; callers retain this value for compatibility with the recorded flow.
pub fn conditions_sha256(
    descriptor: &ArtifactDescriptor,
    spec: &ReproSpec,
    evidence: &ExecutionEvidence,
) -> Result<String, PipelineError> {
    Ok(authoritative_proof_plan(descriptor, spec, evidence)?.conditions_sha256)
}

/// Validates the complete red/green proof and returns its canonical verdict.
pub fn validate_evidence(
    descriptor: &ArtifactDescriptor,
    spec: &ReproSpec,
    evidence: &ExecutionEvidence,
) -> Result<Verdict, PipelineError> {
    validate_repro_spec(spec)?;
    if evidence.session_id != spec.session_id
        || spec.artifact_id != descriptor.artifact_id
        || evidence.check_command != spec.check_command
        || evidence.fix_command != spec.fix_command
        || evidence.red_runs.len() != PROOF_REPEATS_PER_SIDE
        || evidence.green_runs.len() != PROOF_REPEATS_PER_SIDE
    {
        return Err(PipelineError::InvalidProof);
    }

    for record in evidence.red_runs.iter().chain(&evidence.green_runs) {
        validate_run_record(record)?;
    }
    let fix_command = evidence
        .fix_command
        .as_ref()
        .unwrap_or(&evidence.check_command);
    if !records_share_conditions(&evidence.red_runs, &evidence.check_command)
        || !records_share_conditions(&evidence.green_runs, fix_command)
    {
        return Err(PipelineError::ConditionsMismatch);
    }
    let red = &evidence.red_runs[0];
    let green = &evidence.green_runs[0];
    if red.environment_keys != green.environment_keys
        || red.timeout_seconds != green.timeout_seconds
    {
        return Err(PipelineError::ConditionsMismatch);
    }

    let mut spawn_indices = std::collections::BTreeSet::new();
    for record in evidence.red_runs.iter().chain(&evidence.green_runs) {
        if !spawn_indices.insert(record.spawn_index) {
            return Err(PipelineError::SpawnBudgetExceeded);
        }
    }
    let plan = authoritative_proof_plan(descriptor, spec, evidence)?;
    if plan.conditions_sha256 != evidence.conditions_sha256 {
        return Err(PipelineError::ConditionsMismatch);
    }
    for (planned, record) in plan
        .runs
        .iter()
        .zip(evidence.red_runs.iter().chain(&evidence.green_runs))
    {
        let expected_runner = match planned.phase {
            ProofPhase::Red => &plan.conditions.runner_absolute_path,
            ProofPhase::Green => &plan.conditions.fix_runner_absolute_path,
        };
        if record.runner_absolute_path != *expected_runner
            || record.environment_keys != plan.conditions.environment_keys
            || record.timeout_seconds != plan.conditions.timeout_seconds
            || record.spawn_index != planned.spawn_index
            || record.argv != planned.command.argv
        {
            return Err(PipelineError::ConditionsMismatch);
        }
    }

    let red_statuses: Vec<_> = evidence
        .red_runs
        .iter()
        .map(|record| record.internal_status)
        .collect();
    let green_statuses: Vec<_> = evidence
        .green_runs
        .iter()
        .map(|record| record.internal_status)
        .collect();
    let all_red = red_statuses
        .iter()
        .all(|status| *status == InternalCheckStatus::VerifiedRed);
    let all_green_checks = red_statuses
        .iter()
        .all(|status| *status == InternalCheckStatus::VerifiedGreen);
    let all_green_fixes = green_statuses
        .iter()
        .all(|status| *status == InternalCheckStatus::VerifiedGreen);
    let all_not_applicable = green_statuses
        .iter()
        .all(|status| *status == InternalCheckStatus::NotApplicable);

    match evidence.verdict {
        Verdict::Reproduced if evidence.fix_command.is_none() && all_red && all_not_applicable => {
            Ok(Verdict::Reproduced)
        }
        Verdict::FixProven if evidence.fix_command.is_some() && all_red && all_green_fixes => {
            Ok(Verdict::FixProven)
        }
        Verdict::NotReproduced
            if evidence.fix_command.is_none() && all_green_checks && all_not_applicable =>
        {
            Ok(Verdict::NotReproduced)
        }
        Verdict::Inconclusive
            if evidence
                .red_runs
                .iter()
                .chain(&evidence.green_runs)
                .any(|record| record.internal_status == InternalCheckStatus::Flaky)
                || red_statuses.windows(2).any(|pair| pair[0] != pair[1])
                || green_statuses.windows(2).any(|pair| pair[0] != pair[1]) =>
        {
            Ok(Verdict::Inconclusive)
        }
        _ => Err(PipelineError::InvalidProof),
    }
}
