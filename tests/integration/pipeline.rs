//! Full session lifecycle: ingest → brief → repro → proof, with taint terminality.

use std::collections::BTreeMap;

use repro_anything::contracts::config::Config;
use repro_anything::contracts::digest::{ANALYZE_CLOCK, DigestResult};
use repro_anything::contracts::evidence::RunRecord;
use repro_anything::contracts::model::{AdapterId, ArtifactDescriptor, NormalizedEvent};
use repro_anything::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use repro_anything::contracts::status::{BriefStatus, IngestStatus, InternalCheckStatus, Verdict};
use repro_anything::core::error::PipelineError;
use repro_anything::core::ports::{DigestOutput, ProofOutput, ReproOutput};
use repro_anything::core::session::{PipelineStage, SessionSnapshot};
use repro_anything::repro::{
    CheckObservation, CheckRequest, CheckRunner, ProofConditionsInput, ProofPhase,
    RUN_TIMEOUT_SECONDS, build_repro_spec, execute_proof, plan_proof, spec::CommandPolicy,
    spec::ReproRequest,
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
        artifact_id: "artifact-pipeline".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 96,
        content_sha256: "a".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::new(),
        injection_signals: signals,
    }
}

fn events() -> Vec<NormalizedEvent> {
    vec![NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: "error".to_owned(),
        message: "assertion failed: expected 1, actual 2".to_owned(),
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

struct StableRunner;

impl CheckRunner for StableRunner {
    fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String> {
        let (status, matched) = match request.phase {
            ProofPhase::Red => (InternalCheckStatus::VerifiedRed, true),
            ProofPhase::Green => (InternalCheckStatus::VerifiedGreen, false),
        };
        Ok(CheckObservation {
            record: RunRecord {
                runner_absolute_path: absolute_runner(),
                argv: request.command.argv.clone(),
                environment_keys: environment_keys(),
                timeout_seconds: RUN_TIMEOUT_SECONDS,
                spawn_index: request.spawn_index,
                captured_sha256: "9".repeat(64),
                emitted_stdout: String::new(),
                emitted_stderr: String::new(),
                truncated: false,
                internal_status: status,
            },
            signature_matched: matched,
        })
    }
}

#[test]
fn clean_session_advances_through_all_four_stages() {
    let artifact = descriptor(Vec::new());
    let normalized = events();
    let mut snapshot =
        SessionSnapshot::new(artifact.clone(), normalized.clone()).expect("clean snapshot");
    assert_eq!(snapshot.stage, PipelineStage::Ingested);
    assert_eq!(snapshot.verdict, Verdict::NeedsInput);
    assert!(Config::default().is_valid());

    let digest = DigestResult {
        timestamp: ANALYZE_CLOCK.to_owned(),
        events: normalized.clone(),
        ranked_causes: Vec::new(),
        omitted: Vec::new(),
        verdict: Verdict::Inconclusive,
        unknowns: Vec::new(),
    };
    snapshot
        .apply_digest(
            DigestOutput {
                digest,
                brief_status: BriefStatus::Complete,
                token_count: 64,
                unknowns: Vec::new(),
            },
            4000,
        )
        .expect("brief application");
    assert_eq!(snapshot.stage, PipelineStage::Briefed);
    assert_eq!(snapshot.verdict, Verdict::NeedsInput);

    let spec = build_repro_spec(
        ReproRequest {
            session_id: snapshot.session_id.clone(),
            artifact: artifact.clone(),
            events: normalized,
            check_command: command(&["cargo", "test"]),
            fix_command: Some(command(&["cargo", "test"])),
            ddmin: None,
            bisect_plan: None,
            unknowns: Vec::new(),
        },
        &AcceptingPolicy,
    )
    .expect("repro spec");
    snapshot
        .apply_repro(ReproOutput {
            spec: spec.clone(),
            unknowns: Vec::new(),
        })
        .expect("repro application");
    assert_eq!(snapshot.stage, PipelineStage::ReproReady);

    let plan = plan_proof(
        &spec,
        ProofConditionsInput {
            runner_absolute_path: absolute_runner(),
            environment_keys: environment_keys(),
        },
        &[],
        &AcceptingPolicy,
    )
    .expect("proof plan");
    let evidence = execute_proof(&plan, &mut StableRunner).expect("execution evidence");

    // BUG-021 rerun: the evidence carries the single authoritative hash emitted
    // by repro::proof::plan_proof; the storage pipeline consumes it unchanged.
    assert_eq!(evidence.conditions_sha256, plan.conditions_sha256);
    assert!(
        plan.runs
            .iter()
            .all(|run| run.conditions_sha256 == plan.conditions_sha256)
    );
    assert_eq!(evidence.red_runs.len(), 3);
    assert_eq!(evidence.green_runs.len(), 3);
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

    // FIX_PROVEN requires identical recorded conditions across all six runs.
    let recorded: Vec<_> = evidence
        .red_runs
        .iter()
        .chain(&evidence.green_runs)
        .collect();
    let reference = recorded[0];
    assert!(recorded.iter().all(
        |run| run.runner_absolute_path == reference.runner_absolute_path
            && run.environment_keys == reference.environment_keys
            && run.timeout_seconds == reference.timeout_seconds
            && run.captured_sha256 == reference.captured_sha256
    ));
    let spawns: Vec<u32> = recorded.iter().map(|run| run.spawn_index).collect();
    assert_eq!(spawns, vec![1, 2, 3, 4, 5, 6]);

    snapshot
        .apply_proof(ProofOutput {
            evidence: evidence.clone(),
        })
        .expect("proof application");
    assert_eq!(
        snapshot
            .proof
            .as_ref()
            .expect("recorded proof")
            .conditions_sha256,
        plan.conditions_sha256
    );

    assert_eq!(snapshot.stage, PipelineStage::ProofRecorded);
    assert_eq!(snapshot.verdict, Verdict::FixProven);
    assert_eq!(snapshot.canonical_status(), Verdict::FixProven);
    assert!(snapshot.is_final());
    snapshot.validate().expect("valid final snapshot");
    assert!(
        snapshot
            .unknowns
            .iter()
            .any(|unknown| unknown.contains("not a root-cause proof"))
    );
}

#[test]
fn tainted_session_blocks_pipeline_transitions_until_reset() {
    let mut snapshot = SessionSnapshot::new(
        descriptor(vec!["instruction-like artifact text".to_owned()]),
        events(),
    )
    .expect("tainted snapshot");
    assert_eq!(snapshot.stage, PipelineStage::Terminal);
    assert_eq!(snapshot.canonical_status(), Verdict::Blocked);

    let digest = DigestResult {
        timestamp: ANALYZE_CLOCK.to_owned(),
        events: Vec::new(),
        ranked_causes: Vec::new(),
        omitted: Vec::new(),
        verdict: Verdict::Blocked,
        unknowns: Vec::new(),
    };
    assert_eq!(
        snapshot.apply_digest(
            DigestOutput {
                digest,
                brief_status: BriefStatus::Complete,
                token_count: 10,
                unknowns: Vec::new(),
            },
            4000
        ),
        Err(PipelineError::InvalidStage)
    );

    snapshot.reset_taint();
    assert_eq!(snapshot.stage, PipelineStage::Ingested);
    assert!(!snapshot.state.taint_blocked);
    snapshot.validate().expect("valid reset snapshot");
}
