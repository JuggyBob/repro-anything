use serde::Serialize;

use crate::contracts::{
    evidence::{ExecutionEvidence, RunRecord},
    repro::{CommandSpec, FailureSignature, ReproSpec},
    session::SessionState,
    status::{InternalCheckStatus, Verdict},
};
use crate::repro::{
    HARD_TOTAL_SECONDS, MAX_EMITTED_BYTES, MAX_SPAWNS, REPEATS_PER_PHASE, RUN_TIMEOUT_SECONDS,
    error::ReproError,
    generate::validate_relative_path,
    hash::{canonical_sha256, is_sha256_hex, sha256_hex, truncate_utf8},
    signature::validate_signature,
    spec::{CommandPolicy, validate_command_shape},
};

const MAX_UNKNOWN_BYTES: usize = 512;
const MAX_UNKNOWNS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofPhase {
    Red,
    Green,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionFile {
    pub path: String,
    pub sha256: String,
}

/// The single immutable condition record shared by all six planned observations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionConditions {
    pub contract_version: String,
    pub session_id: String,
    pub check_command: CommandSpec,
    pub fix_command: CommandSpec,
    pub signature_sha256: String,
    pub generated_files: Vec<ConditionFile>,
    pub runner_absolute_path: String,
    /// Catalogue-resolved absolute path for the green/fix phase. It is stored
    /// explicitly so exact per-phase comparison never assumes one runner.
    pub fix_runner_absolute_path: String,
    pub environment_keys: Vec<String>,
    pub timeout_seconds: u32,
    pub hard_total_seconds: u32,
    pub max_spawns: u32,
    pub capture_limit_bytes: u64,
    pub emit_limit_bytes: u64,
    pub network_calls_allowed: bool,
}

/// Security-owned values injected by the caller; no values are inferred here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofConditionsInput {
    pub runner_absolute_path: String,
    pub environment_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedRun {
    pub phase: ProofPhase,
    pub repeat: u8,
    pub spawn_index: u32,
    pub command: CommandSpec,
    pub expected_internal_status: InternalCheckStatus,
    pub conditions_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofPlan {
    pub contract_version: String,
    pub session_id: String,
    pub signature: FailureSignature,
    pub check_command: CommandSpec,
    pub fix_command: CommandSpec,
    pub conditions: ExecutionConditions,
    pub conditions_sha256: String,
    pub runs: Vec<PlannedRun>,
    pub unknowns: Vec<String>,
}

/// Caller-owned port. The implementation owns the security executor; this
/// module only requests a bounded observation and records its evidence.
pub trait CheckRunner {
    fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckRequest<'a> {
    pub session_id: &'a str,
    pub phase: ProofPhase,
    pub repeat: u8,
    pub spawn_index: u32,
    pub command: &'a CommandSpec,
    pub expected_signature: &'a FailureSignature,
    pub conditions_sha256: &'a str,
    pub timeout_seconds: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckObservation {
    pub record: RunRecord,
    pub signature_matched: bool,
}

/// Builds exactly three red and three green observations with identical
/// recorded conditions. Taint and command policy are checked before planning.
pub fn plan_proof(
    spec: &ReproSpec,
    input: ProofConditionsInput,
    injection_signals: &[String],
    policy: &dyn CommandPolicy,
) -> Result<ProofPlan, ReproError> {
    if !injection_signals.is_empty() {
        return Err(ReproError::Tainted(SessionState::tainted()));
    }
    if spec.contract_version != crate::contracts::CONTRACT_VERSION
        || spec.session_id.trim().is_empty()
        || spec.session_id.len() > 256
        || spec.generated_files.is_empty()
    {
        return Err(ReproError::InvalidConditions);
    }
    validate_signature(&spec.signature)?;
    validate_command_shape(&spec.check_command)?;
    let fix_command = spec
        .fix_command
        .as_ref()
        .ok_or(ReproError::MissingFixCommand)?;
    validate_command_shape(fix_command)?;
    policy
        .validate(&spec.check_command)
        .map_err(ReproError::CommandRejected)?;
    policy
        .validate(fix_command)
        .map_err(ReproError::CommandRejected)?;
    if input.runner_absolute_path.is_empty()
        || !std::path::Path::new(&input.runner_absolute_path).is_absolute()
    {
        return Err(ReproError::InvalidConditions);
    }
    let fix_runner_absolute_path = match policy.resolve_absolute_path(fix_command.runner) {
        Some(path) if !path.is_empty() && std::path::Path::new(&path).is_absolute() => path,
        Some(_) => return Err(ReproError::InvalidConditions),
        None => input.runner_absolute_path.clone(),
    };

    let mut generated_files = Vec::with_capacity(spec.generated_files.len());
    for file in &spec.generated_files {
        validate_relative_path(&file.path)?;
        generated_files.push(ConditionFile {
            path: file.path.clone(),
            sha256: sha256_hex(file.content.as_bytes()),
        });
    }
    let environment_keys = input.environment_keys;
    for key in &environment_keys {
        if key.is_empty()
            || key.trim() != key.as_str()
            || key.contains('=')
            || key.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(ReproError::InvalidConditions);
        }
    }

    let conditions = ExecutionConditions {
        contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
        session_id: spec.session_id.clone(),
        check_command: spec.check_command.clone(),
        fix_command: fix_command.clone(),
        signature_sha256: spec.signature.stable_sha256.clone(),
        generated_files,
        runner_absolute_path: input.runner_absolute_path,
        fix_runner_absolute_path,
        environment_keys,
        timeout_seconds: RUN_TIMEOUT_SECONDS,
        hard_total_seconds: HARD_TOTAL_SECONDS,
        max_spawns: MAX_SPAWNS,
        capture_limit_bytes: 1024 * 1024,
        emit_limit_bytes: MAX_EMITTED_BYTES as u64,
        network_calls_allowed: false,
    };
    let conditions_sha256 = canonical_sha256(&conditions)?;
    let mut runs = Vec::with_capacity(6);
    for phase in [ProofPhase::Red, ProofPhase::Green] {
        let command = match phase {
            ProofPhase::Red => &spec.check_command,
            ProofPhase::Green => fix_command,
        };
        let expected_internal_status = match phase {
            ProofPhase::Red => InternalCheckStatus::VerifiedRed,
            ProofPhase::Green => InternalCheckStatus::VerifiedGreen,
        };
        for repeat in 1..=REPEATS_PER_PHASE {
            let spawn_index = runs.len() as u32 + 1;
            runs.push(PlannedRun {
                phase,
                repeat,
                spawn_index,
                command: command.clone(),
                expected_internal_status,
                conditions_sha256: conditions_sha256.clone(),
            });
        }
    }
    if runs.len() != 6 || runs.len() as u32 > MAX_SPAWNS {
        return Err(ReproError::InvalidConditions);
    }
    let unknowns = normalize_unknowns(&spec.unknowns)?;

    Ok(ProofPlan {
        contract_version: spec.contract_version.clone(),
        session_id: spec.session_id.clone(),
        signature: spec.signature.clone(),
        check_command: spec.check_command.clone(),
        fix_command: fix_command.clone(),
        conditions,
        conditions_sha256,
        runs,
        unknowns,
    })
}

/// Executes every planned observation through the injected port and returns the
/// frozen evidence envelope. No process is created in this module.
pub fn execute_proof(
    plan: &ProofPlan,
    runner: &mut dyn CheckRunner,
) -> Result<ExecutionEvidence, ReproError> {
    if plan.runs.len() != 6 {
        return Err(ReproError::InvalidConditions);
    }
    let mut red_runs = Vec::with_capacity(3);
    let mut green_runs = Vec::with_capacity(3);
    let mut unknowns = plan.unknowns.clone();

    for planned in &plan.runs {
        let request = CheckRequest {
            session_id: &plan.session_id,
            phase: planned.phase,
            repeat: planned.repeat,
            spawn_index: planned.spawn_index,
            command: &planned.command,
            expected_signature: &plan.signature,
            conditions_sha256: &plan.conditions_sha256,
            timeout_seconds: plan.conditions.timeout_seconds,
        };
        let observation = runner.run(&request).map_err(ReproError::RunnerFailed)?;
        validate_observation(&observation, &request, &plan.conditions)?;
        if observation.record.truncated {
            push_unknown(&mut unknowns, "captured output was truncated");
        }
        match observation.record.internal_status {
            InternalCheckStatus::Flaky => {
                push_unknown(&mut unknowns, "flaky check result was recorded")
            }
            InternalCheckStatus::NotApplicable => {
                push_unknown(&mut unknowns, "not-applicable check result was recorded")
            }
            InternalCheckStatus::VerifiedRed | InternalCheckStatus::VerifiedGreen => {}
        }
        match planned.phase {
            ProofPhase::Red => red_runs.push(observation.record),
            ProofPhase::Green => green_runs.push(observation.record),
        }
    }

    let red_count = red_runs
        .iter()
        .filter(|record| record.internal_status == InternalCheckStatus::VerifiedRed)
        .count();
    let green_count = green_runs
        .iter()
        .filter(|record| record.internal_status == InternalCheckStatus::VerifiedGreen)
        .count();
    let verdict = if red_count == 3 && green_count == 3 {
        Verdict::FixProven
    } else if red_count == 0 {
        Verdict::NotReproduced
    } else {
        push_unknown(
            &mut unknowns,
            "a repeated phase did not record three stable results",
        );
        Verdict::Inconclusive
    };

    Ok(ExecutionEvidence {
        session_id: plan.session_id.clone(),
        check_command: plan.check_command.clone(),
        fix_command: Some(plan.fix_command.clone()),
        red_runs,
        green_runs,
        conditions_sha256: plan.conditions_sha256.clone(),
        verdict,
        unknowns: normalize_unknowns(&unknowns)?,
    })
}

// TEMPORARY observability under DECISION-100 and DECISION-101. This hook
// covers every ReproError::InvalidRunRecord construction site in src/repro/**;
// there are no ReproError::InvalidProof constructions in this crate. It MUST be
// removed with the fix. It only reads a debug env var and writes stderr; no
// validation rule, status, taint, security invariant or exit code is changed.
fn debug_invalid_run_record(
    message: &str,
    request: &CheckRequest<'_>,
    conditions: &ExecutionConditions,
    record: &RunRecord,
) {
    if std::env::var("REPRO_DEBUG_PROOF").as_deref() == Ok("1") {
        eprintln!(
            "REPRO_DEBUG_PROOF InvalidRunRecord: message={message:?} error={:?}\n\
             expected_conditions={conditions:?}\n\
             conditions_sha256={}\n\
             expected_spawn_index={}\n\
             observed_record={record:?}",
            ReproError::InvalidRunRecord(message.to_owned()),
            request.conditions_sha256,
            request.spawn_index
        );
    }
}

fn validate_observation(
    observation: &CheckObservation,
    request: &CheckRequest<'_>,
    conditions: &ExecutionConditions,
) -> Result<(), ReproError> {
    let record = &observation.record;
    let expected_runner_path = match request.phase {
        ProofPhase::Red => &conditions.runner_absolute_path,
        ProofPhase::Green => &conditions.fix_runner_absolute_path,
    };
    if record.runner_absolute_path != *expected_runner_path {
        debug_invalid_run_record("runner path differs", request, conditions, record);
        return Err(ReproError::InvalidRunRecord(
            "runner path differs".to_owned(),
        ));
    }
    if record.argv != request.command.argv {
        debug_invalid_run_record("argv differs", request, conditions, record);
        return Err(ReproError::InvalidRunRecord("argv differs".to_owned()));
    }
    if record.environment_keys != conditions.environment_keys {
        debug_invalid_run_record("environment keys differ", request, conditions, record);
        return Err(ReproError::InvalidRunRecord(
            "environment keys differ".to_owned(),
        ));
    }
    if record.timeout_seconds != RUN_TIMEOUT_SECONDS {
        debug_invalid_run_record("timeout differs", request, conditions, record);
        return Err(ReproError::InvalidRunRecord("timeout differs".to_owned()));
    }
    if record.spawn_index != request.spawn_index || record.spawn_index > MAX_SPAWNS {
        debug_invalid_run_record("spawn index differs", request, conditions, record);
        return Err(ReproError::InvalidRunRecord(
            "spawn index differs".to_owned(),
        ));
    }
    if !is_sha256_hex(&record.captured_sha256) {
        debug_invalid_run_record("capture hash is invalid", request, conditions, record);
        return Err(ReproError::InvalidRunRecord(
            "capture hash is invalid".to_owned(),
        ));
    }
    if record.emitted_stdout.len() > MAX_EMITTED_BYTES
        || record.emitted_stdout.chars().count() > MAX_EMITTED_BYTES
        || record.emitted_stderr.len() > MAX_EMITTED_BYTES
        || record.emitted_stderr.chars().count() > MAX_EMITTED_BYTES
    {
        debug_invalid_run_record("emitted output exceeds its cap", request, conditions, record);
        return Err(ReproError::InvalidRunRecord(
            "emitted output exceeds its cap".to_owned(),
        ));
    }
    match (record.internal_status, observation.signature_matched) {
        (InternalCheckStatus::VerifiedRed, true)
        | (InternalCheckStatus::VerifiedGreen, false)
        | (InternalCheckStatus::Flaky, _)
        | (InternalCheckStatus::NotApplicable, _) => Ok(()),
        _ => {
            debug_invalid_run_record(
                "internal status contradicts signature matching",
                request,
                conditions,
                record,
            );
            Err(ReproError::InvalidRunRecord(
                "internal status contradicts signature matching".to_owned(),
            ))
        }
    }
}

fn push_unknown(unknowns: &mut Vec<String>, value: &str) {
    if !unknowns.iter().any(|existing| existing == value) {
        unknowns.push(value.to_owned());
    }
}

fn normalize_unknowns(unknowns: &[String]) -> Result<Vec<String>, ReproError> {
    if unknowns.len() > MAX_UNKNOWNS {
        return Err(ReproError::InvalidConditions);
    }
    let mut normalized = Vec::with_capacity(unknowns.len());
    for unknown in unknowns {
        let unknown = unknown.trim();
        if unknown.is_empty() || unknown.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(ReproError::InvalidConditions);
        }
        normalized.push(truncate_utf8(unknown, MAX_UNKNOWN_BYTES).to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{
        model::{AdapterId, ArtifactDescriptor, IngestStatus, NormalizedEvent},
        repro::{CommandProvenance, RunnerKind},
    };
    use crate::repro::spec::build_repro_spec;

    #[derive(Debug)]
    struct AcceptingPolicy;

    impl CommandPolicy for AcceptingPolicy {
        fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
            Ok(())
        }
    }

    struct StubRunner {
        runner_path: String,
        environment_keys: Vec<String>,
    }

    impl CheckRunner for StubRunner {
        fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String> {
            let (status, matched) = match request.phase {
                ProofPhase::Red => (InternalCheckStatus::VerifiedRed, true),
                ProofPhase::Green => (InternalCheckStatus::VerifiedGreen, false),
            };
            Ok(CheckObservation {
                record: RunRecord {
                    runner_absolute_path: self.runner_path.clone(),
                    argv: request.command.argv.clone(),
                    environment_keys: self.environment_keys.clone(),
                    timeout_seconds: RUN_TIMEOUT_SECONDS,
                    spawn_index: request.spawn_index,
                    captured_sha256: "0".repeat(64),
                    emitted_stdout: String::new(),
                    emitted_stderr: String::new(),
                    truncated: false,
                    internal_status: status,
                },
                signature_matched: matched,
            })
        }
    }

    fn spec() -> ReproSpec {
        build_repro_spec(
            crate::repro::spec::ReproRequest {
                session_id: "session-1".to_owned(),
                artifact: ArtifactDescriptor {
                    artifact_id: "artifact-1".to_owned(),
                    adapter: AdapterId::TextStack,
                    received_bytes: 10,
                    content_sha256: "0".repeat(64),
                    ingest_status: IngestStatus::Parsed,
                    truncated: false,
                    warnings: Vec::new(),
                    injection_signals: Vec::new(),
                },
                events: vec![NormalizedEvent {
                    timestamp: "1970-01-01T00:00:00Z".to_owned(),
                    severity: "error".to_owned(),
                    message: "assertion failed".to_owned(),
                    source: "test-runner".to_owned(),
                    trace_id: None,
                    span_id: None,
                    attributes: std::collections::BTreeMap::new(),
                }],
                check_command: CommandSpec {
                    runner: RunnerKind::CargoTest,
                    argv: vec!["cargo".to_owned(), "test".to_owned()],
                    command_provenance: CommandProvenance::Template,
                },
                fix_command: Some(CommandSpec {
                    runner: RunnerKind::CargoTest,
                    argv: vec![
                        "cargo".to_owned(),
                        "test".to_owned(),
                        "--test".to_owned(),
                        "fixed".to_owned(),
                    ],
                    command_provenance: CommandProvenance::Template,
                }),
                ddmin: None,
                bisect_plan: None,
                unknowns: Vec::new(),
            },
            &AcceptingPolicy,
        )
        .expect("repro spec")
    }

    #[test]
    fn proof_plan_has_three_and_three_identical_condition_runs() {
        let plan = plan_proof(
            &spec(),
            ProofConditionsInput {
                runner_absolute_path: if cfg!(windows) {
                    r"C:\bin\cargo.exe".to_owned()
                } else {
                    "/usr/bin/cargo".to_owned()
                },
                environment_keys: vec!["PATH".to_owned(), "TZ".to_owned()],
            },
            &[],
            &AcceptingPolicy,
        )
        .expect("proof plan");
        assert_eq!(plan.runs.len(), 6);
        assert_eq!(
            plan.runs
                .iter()
                .filter(|run| run.phase == ProofPhase::Red)
                .count(),
            3
        );
        assert_eq!(
            plan.runs
                .iter()
                .filter(|run| run.phase == ProofPhase::Green)
                .count(),
            3
        );
        assert!(
            plan.runs
                .iter()
                .all(|run| run.conditions_sha256 == plan.conditions_sha256)
        );
    }

    #[test]
    fn injected_runner_produces_frozen_evidence() {
        let runner_path = if cfg!(windows) {
            r"C:\bin\cargo.exe".to_owned()
        } else {
            "/usr/bin/cargo".to_owned()
        };
        let environment_keys = vec!["PATH".to_owned(), "TZ".to_owned()];
        let plan = plan_proof(
            &spec(),
            ProofConditionsInput {
                runner_absolute_path: runner_path.clone(),
                environment_keys: environment_keys.clone(),
            },
            &[],
            &AcceptingPolicy,
        )
        .expect("proof plan");
        let mut runner = StubRunner {
            runner_path,
            environment_keys,
        };
        let evidence = execute_proof(&plan, &mut runner).expect("evidence");
        assert_eq!(evidence.verdict, Verdict::FixProven);
        assert_eq!(evidence.red_runs.len(), 3);
        assert_eq!(evidence.green_runs.len(), 3);
    }
}
