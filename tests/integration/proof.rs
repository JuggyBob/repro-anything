//! Independent verification of the 3/3 red/green proof envelope.

use std::collections::BTreeMap;

use repro_anything::contracts::evidence::RunRecord;
use repro_anything::contracts::model::{
    AdapterId, ArtifactDescriptor, IngestStatus, NormalizedEvent,
};
use repro_anything::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use repro_anything::contracts::session::SessionState;
use repro_anything::contracts::status::{InternalCheckStatus, Verdict};
use repro_anything::repro::{
    CheckObservation, CheckRequest, CheckRunner, ProofConditionsInput, ProofPhase,
    REPEATS_PER_PHASE, RUN_TIMEOUT_SECONDS, ReproError, execute_proof, plan_proof,
    spec::CommandPolicy, spec::ReproRequest,
};

#[derive(Debug)]
struct AcceptingPolicy;

impl CommandPolicy for AcceptingPolicy {
    fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
        Ok(())
    }
}

fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-proof".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 64,
        content_sha256: "e".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::new(),
        injection_signals: signals,
    }
}

fn events() -> Vec<NormalizedEvent> {
    vec![NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: "assertion failed".to_owned(),
        source: "test-runner".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    }]
}

fn command(argv: &[&str]) -> CommandSpec {
    CommandSpec {
        runner: RunnerKind::CargoTest,
        argv: argv.iter().map(|item| (*item).to_owned()).collect(),
        command_provenance: CommandProvenance::Template,
    }
}

fn spec() -> repro_anything::contracts::repro::ReproSpec {
    repro_anything::repro::build_repro_spec(
        ReproRequest {
            session_id: "session-proof".to_owned(),
            artifact: descriptor(Vec::new()),
            events: events(),
            check_command: command(&["cargo", "test"]),
            fix_command: Some(command(&["cargo", "test", "--test", "fixed"])),
            ddmin: None,
            bisect_plan: None,
            unknowns: Vec::new(),
        },
        &AcceptingPolicy,
    )
    .expect("repro spec")
}

fn absolute_runner() -> String {
    if cfg!(windows) {
        r"C:\bin\cargo.exe".to_owned()
    } else {
        "/usr/bin/cargo".to_owned()
    }
}

fn environment_keys() -> Vec<String> {
    vec!["PATH".to_owned(), "TZ".to_owned()]
}

fn conditions() -> ProofConditionsInput {
    ProofConditionsInput {
        runner_absolute_path: absolute_runner(),
        environment_keys: environment_keys(),
    }
}

fn observation(
    request: &CheckRequest<'_>,
    status: InternalCheckStatus,
    matched: bool,
) -> CheckObservation {
    CheckObservation {
        record: RunRecord {
            runner_absolute_path: absolute_runner(),
            argv: request.command.argv.clone(),
            environment_keys: environment_keys(),
            timeout_seconds: RUN_TIMEOUT_SECONDS,
            spawn_index: request.spawn_index,
            captured_sha256: "f".repeat(64),
            emitted_stdout: String::new(),
            emitted_stderr: String::new(),
            truncated: false,
            internal_status: status,
        },
        signature_matched: matched,
    }
}

struct StableRunner;

impl CheckRunner for StableRunner {
    fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String> {
        let (status, matched) = match request.phase {
            ProofPhase::Red => (InternalCheckStatus::VerifiedRed, true),
            ProofPhase::Green => (InternalCheckStatus::VerifiedGreen, false),
        };
        Ok(observation(request, status, matched))
    }
}

struct NeverRedRunner;

impl CheckRunner for NeverRedRunner {
    fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String> {
        Ok(observation(
            request,
            InternalCheckStatus::VerifiedGreen,
            false,
        ))
    }
}

#[test]
fn plan_produces_three_red_and_three_green_under_one_condition_hash() {
    let plan = plan_proof(&spec(), conditions(), &[], &AcceptingPolicy).expect("proof plan");
    assert_eq!(REPEATS_PER_PHASE, 3);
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
    assert_eq!(
        plan.runs
            .iter()
            .map(|run| run.spawn_index)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6]
    );
    assert_eq!(plan.conditions.timeout_seconds, RUN_TIMEOUT_SECONDS);
    assert_eq!(plan.conditions.hard_total_seconds, 600);
    assert_eq!(plan.conditions.max_spawns, 20);
    assert!(!plan.conditions.network_calls_allowed);
}

#[test]
fn stable_red_green_runs_yield_fix_proven_evidence() {
    let plan = plan_proof(&spec(), conditions(), &[], &AcceptingPolicy).expect("proof plan");
    let evidence = execute_proof(&plan, &mut StableRunner).expect("execution evidence");
    assert_eq!(evidence.verdict, Verdict::FixProven);
    assert_eq!(evidence.red_runs.len(), 3);
    assert_eq!(evidence.green_runs.len(), 3);
    assert_eq!(evidence.conditions_sha256, plan.conditions_sha256);
    assert!(
        evidence
            .red_runs
            .iter()
            .all(|run| run.internal_status == InternalCheckStatus::VerifiedRed)
    );
    assert!(
        evidence
            .green_runs
            .iter()
            .all(|run| run.internal_status == InternalCheckStatus::VerifiedGreen)
    );
}

#[test]
fn absent_red_runs_yield_not_reproduced_without_inventing_proof() {
    let plan = plan_proof(&spec(), conditions(), &[], &AcceptingPolicy).expect("proof plan");
    let evidence = execute_proof(&plan, &mut NeverRedRunner).expect("execution evidence");
    assert_eq!(evidence.verdict, Verdict::NotReproduced);
    assert_eq!(evidence.red_runs.len(), 3);
    assert_eq!(evidence.green_runs.len(), 3);
}

#[test]
fn taint_and_relative_runner_paths_are_refused_before_planning() {
    assert_eq!(
        plan_proof(
            &spec(),
            conditions(),
            &["instruction-like text".to_owned()],
            &AcceptingPolicy
        ),
        Err(ReproError::Tainted(SessionState::tainted()))
    );

    let relative = ProofConditionsInput {
        runner_absolute_path: "cargo".to_owned(),
        environment_keys: vec!["PATH".to_owned()],
    };
    assert_eq!(
        plan_proof(&spec(), relative, &[], &AcceptingPolicy),
        Err(ReproError::InvalidConditions)
    );
}
