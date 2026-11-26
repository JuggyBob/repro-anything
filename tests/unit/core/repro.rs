//! Independent checks of repro signatures, provenance rejection, and bounded ddmin.

use std::collections::BTreeMap;

use repro_anything::contracts::model::{
    AdapterId, ArtifactDescriptor, IngestStatus, NormalizedEvent,
};
use repro_anything::contracts::repro::{
    CommandProvenance, CommandSpec, Ddmin, FailureSignature, RunnerKind,
};
use repro_anything::contracts::session::SessionState;
use repro_anything::repro::{
    DdminLimits, DdminOracle, ReproError, ReproRequest, build_repro_spec, command_from_boundary,
    extract_signature, minimize, signature::signature_from_observation, spec::CommandPolicy,
};

#[derive(Debug)]
struct AcceptingPolicy;

impl CommandPolicy for AcceptingPolicy {
    fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug)]
struct RejectingPolicy;

impl CommandPolicy for RejectingPolicy {
    fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
        Err("runner is not in the closed catalogue".to_owned())
    }
}

fn artifact(signals: Vec<String>) -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-repro".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 64,
        content_sha256: "c".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::new(),
        injection_signals: signals,
    }
}

fn event(message: &str) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: message.to_owned(),
        source: "test-runner".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    }
}

fn command() -> CommandSpec {
    CommandSpec {
        runner: RunnerKind::CargoTest,
        argv: vec!["cargo".to_owned(), "test".to_owned()],
        command_provenance: CommandProvenance::Template,
    }
}

fn request() -> ReproRequest {
    ReproRequest {
        session_id: "session-1".to_owned(),
        artifact: artifact(Vec::new()),
        events: vec![event("assertion failed: expected 1, actual 2")],
        check_command: command(),
        fix_command: None,
        ddmin: None,
        bisect_plan: None,
        unknowns: vec![
            "runtime unavailable".to_owned(),
            "runtime unavailable".to_owned(),
        ],
    }
}

#[test]
fn signature_extraction_is_deterministic_and_taint_is_rejected_first() {
    let events = vec![
        event("service started"),
        event("panicked at assertion failed: expected 2"),
    ];
    let first = extract_signature(&artifact(Vec::new()), &events).expect("first signature");
    let second = extract_signature(&artifact(Vec::new()), &events).expect("second signature");
    assert_eq!(first, second);
    assert!(
        first.signature.normalized_message.contains("expected"),
        "normalized message: {:?}",
        first.signature.normalized_message
    );
    assert_eq!(first.signature.stable_sha256.len(), 64);

    assert_eq!(
        extract_signature(&artifact(vec!["signal".to_owned()]), &events),
        Err(ReproError::Tainted(SessionState::tainted()))
    );
    assert_eq!(
        extract_signature(&artifact(Vec::new()), &[]),
        Err(ReproError::NoFailureEvent)
    );
}

#[test]
fn signature_hash_is_stable_under_dynamic_noise() {
    let baseline = signature_from_observation(&repro_anything::repro::FailureObservation {
        exception_type: Some("AssertionError".to_owned()),
        message: "assertion failed at 2026-11-25T00:00:00Z 0xdeadbeef".to_owned(),
        stack_frames: vec!["at repro::test (repro.rs:12)".to_owned()],
    })
    .expect("baseline signature");
    let noisy = signature_from_observation(&repro_anything::repro::FailureObservation {
        exception_type: Some("AssertionError".to_owned()),
        message: "assertion failed at 2026-01-01T12:34:56Z 0xabc123".to_owned(),
        stack_frames: vec!["at repro::test (repro.rs:12)".to_owned()],
    })
    .expect("noisy signature");
    assert_eq!(baseline.stable_sha256, noisy.stable_sha256);
    assert!(baseline.normalized_message.contains("<timestamp>"));
    assert!(baseline.normalized_message.contains("<hex>"));
}

#[test]
fn command_boundary_rejects_artifact_provenance_and_unknown_fields() {
    let artifact_provenance = serde_json::json!({
        "runner": "cargo-test",
        "argv": ["cargo", "test"],
        "commandProvenance": "artifact"
    });
    assert_eq!(
        command_from_boundary(artifact_provenance),
        Err(ReproError::ArtifactProvenanceRejected)
    );

    let extra_field = serde_json::json!({
        "runner": "cargo-test",
        "argv": ["cargo", "test"],
        "commandProvenance": "template",
        "shell": "sh"
    });
    assert_eq!(
        command_from_boundary(extra_field),
        Err(ReproError::InvalidCommandBoundary)
    );

    let valid = serde_json::json!({
        "runner": "cargo-nextest",
        "argv": ["cargo", "nextest", "run"],
        "commandProvenance": "caller"
    });
    assert_eq!(
        command_from_boundary(valid).expect("valid boundary"),
        CommandSpec {
            runner: RunnerKind::CargoNextest,
            argv: vec!["cargo".to_owned(), "nextest".to_owned(), "run".to_owned()],
            command_provenance: CommandProvenance::Caller,
        }
    );
}

#[test]
fn repro_spec_is_deterministic_and_normalizes_unknowns() {
    let first = build_repro_spec(request(), &AcceptingPolicy).expect("first spec");
    let second = build_repro_spec(request(), &AcceptingPolicy).expect("second spec");
    assert_eq!(first, second);
    assert_eq!(first.contract_version, "1.0.0");
    assert_eq!(first.generated_files.len(), 1);
    assert!(first.generated_files[0].path.contains("repro"));
    assert!(
        first
            .unknowns
            .iter()
            .any(|item| item.contains("fix command"))
    );
    assert_eq!(
        first
            .unknowns
            .iter()
            .filter(|item| item.as_str() == "runtime unavailable")
            .count(),
        1
    );
    assert!(first.unknowns.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn repro_spec_rejects_taint_and_policy_refusals() {
    let mut tainted = request();
    tainted.artifact.injection_signals = vec!["instruction-like text".to_owned()];
    assert_eq!(
        build_repro_spec(tainted, &AcceptingPolicy),
        Err(ReproError::Tainted(SessionState::tainted()))
    );

    assert_eq!(
        build_repro_spec(request(), &RejectingPolicy),
        Err(ReproError::CommandRejected(
            "runner is not in the closed catalogue".to_owned()
        ))
    );
}

#[test]
fn invalid_ddmin_records_are_refused_by_the_spec() {
    let mut invalid = request();
    invalid.ddmin = Some(Ddmin {
        bounded: false,
        input_sha256: "0".repeat(64),
        output_sha256: "0".repeat(64),
    });
    assert_eq!(
        build_repro_spec(invalid, &AcceptingPolicy),
        Err(ReproError::InvalidDdmin)
    );
}

struct ContainsX {
    calls: u32,
}

impl DdminOracle for ContainsX {
    fn reproduces(&mut self, candidate: &[u8]) -> Result<bool, String> {
        self.calls += 1;
        Ok(candidate.contains(&b'x'))
    }
}

struct NeverReproduces;

impl DdminOracle for NeverReproduces {
    fn reproduces(&mut self, _candidate: &[u8]) -> Result<bool, String> {
        Ok(false)
    }
}

#[test]
fn ddmin_is_deterministic_bounded_and_observable() {
    let limits = DdminLimits::default();
    let mut first = ContainsX { calls: 0 };
    let mut second = ContainsX { calls: 0 };
    let first_outcome = minimize(b"axbxcxd", limits, &mut first).expect("first minimization");
    let second_outcome = minimize(b"axbxcxd", limits, &mut second).expect("second minimization");
    assert_eq!(first_outcome, second_outcome);
    assert_eq!(first.calls, second.calls);
    assert_eq!(first_outcome.minimized, b"x");
    assert!(first_outcome.record.bounded);
    assert_eq!(first_outcome.record.input_sha256.len(), 64);
    assert_eq!(first_outcome.record.output_sha256.len(), 64);
    assert_eq!(first_outcome.oracle_calls, first.calls);
    assert!(first_outcome.oracle_calls <= limits.max_oracle_calls);
    assert!(!first_outcome.budget_exhausted);
}

#[test]
fn ddmin_rejects_non_reproducing_inputs_and_oversized_limits() {
    assert_eq!(
        minimize(b"abc", DdminLimits::default(), &mut NeverReproduces),
        Err(ReproError::DdminDidNotReproduce)
    );
    let bad_calls = DdminLimits {
        max_oracle_calls: 0,
        ..DdminLimits::default()
    };
    assert_eq!(
        minimize(b"axb", bad_calls, &mut ContainsX { calls: 0 }),
        Err(ReproError::DdminLimitsInvalid)
    );
    let bad_elements = DdminLimits {
        min_elements: 4,
        ..DdminLimits::default()
    };
    assert_eq!(
        minimize(b"axb", bad_elements, &mut ContainsX { calls: 0 }),
        Err(ReproError::DdminLimitsInvalid)
    );
}

#[test]
fn ddmin_reports_budget_exhaustion_instead_of_exceeding_it() {
    let limits = DdminLimits {
        max_oracle_calls: 2,
        ..DdminLimits::default()
    };
    let mut oracle = ContainsX { calls: 0 };
    let outcome = minimize(b"axbxcxd", limits, &mut oracle).expect("bounded minimization");
    assert!(outcome.budget_exhausted);
    assert!(outcome.oracle_calls <= limits.max_oracle_calls);
    assert!(outcome.minimized.contains(&b'x'));
}

#[test]
fn failure_signature_requires_some_evidence() {
    let empty = FailureSignature {
        exception_type: None,
        normalized_message: String::new(),
        stack_frames: Vec::new(),
        stable_sha256: "0".repeat(64),
    };
    assert!(!repro_anything::repro::match_failure(
        &repro_anything::repro::FailureObservation {
            exception_type: None,
            message: String::new(),
            stack_frames: Vec::new(),
        },
        &empty
    ));
}
