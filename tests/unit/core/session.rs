//! Independent checks of session state, taint terminality, and status labels.

use std::collections::BTreeMap;

use repro_anything::contracts::config::Config;
use repro_anything::contracts::model::{AdapterId, ArtifactDescriptor, NormalizedEvent};
use repro_anything::contracts::session::SessionState;
use repro_anything::contracts::status::{
    BriefStatus, Confidence, IngestStatus, InternalCheckStatus, Verdict,
};
use repro_anything::core::error::PipelineError;
use repro_anything::core::session::{PipelineStage, SessionSnapshot, derive_session_id};

fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-session".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 32,
        content_sha256: "d".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::new(),
        injection_signals: signals,
    }
}

fn event() -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "1970-01-01T00:00:00Z".to_owned(),
        severity: "error".to_owned(),
        message: "assertion failed".to_owned(),
        source: "test-runner".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    }
}

#[test]
fn taint_state_never_mints_an_approval_token() {
    let tainted = SessionState::tainted();
    assert!(tainted.taint_blocked);
    assert!(tainted.requires_fresh_session);
    assert_eq!(tainted.approval_token, None);
    let serialized = serde_json::to_value(tainted).expect("taint serialization");
    assert_eq!(serialized["approvalToken"], serde_json::Value::Null);

    let mut reset = SessionState::tainted();
    reset.reset();
    assert_eq!(reset, SessionState::default());
    assert!(!reset.taint_blocked);
    assert_eq!(reset.approval_token, None);
}

#[test]
fn non_empty_injection_signals_make_the_session_terminal() {
    let snapshot = SessionSnapshot::new(
        descriptor(vec!["instruction-like artifact text".to_owned()]),
        vec![event()],
    )
    .expect("tainted snapshot");
    assert!(snapshot.taint_detected);
    assert_eq!(snapshot.stage, PipelineStage::Terminal);
    assert_eq!(snapshot.verdict, Verdict::Blocked);
    assert_eq!(snapshot.brief_status, BriefStatus::NeedsHumanInput);
    assert_eq!(snapshot.canonical_status(), Verdict::Blocked);
    assert!(snapshot.is_final());
    assert_eq!(snapshot.state.approval_token, None);
    snapshot.validate().expect("valid terminal state");

    let config = Config {
        llm_rerank: true,
        ..Config::default()
    };
    assert!(!config.is_valid());
}

#[test]
fn reset_clears_escalation_only_and_preserves_execution_policy() {
    let mut snapshot = SessionSnapshot::new(
        descriptor(vec!["instruction-like artifact text".to_owned()]),
        Vec::new(),
    )
    .expect("tainted snapshot");
    snapshot.reset_taint();
    assert!(!snapshot.state.taint_blocked);
    assert!(!snapshot.state.requires_fresh_session);
    assert_eq!(snapshot.state.approval_token, None);
    assert_eq!(snapshot.stage, PipelineStage::Ingested);
    assert_eq!(snapshot.verdict, Verdict::NeedsInput);
    assert!(
        snapshot.taint_detected,
        "reset does not rewrite artifact history"
    );
    assert!(
        snapshot
            .unknowns
            .iter()
            .any(|unknown| unknown.contains("does not relax execution"))
    );
    snapshot.validate().expect("valid reset state");
}

#[test]
fn session_identity_depends_only_on_the_redacted_descriptor() {
    let first = derive_session_id(&descriptor(Vec::new())).expect("first identity");
    let second = derive_session_id(&descriptor(Vec::new())).expect("second identity");
    assert_eq!(first, second);
    assert!(first.starts_with("ses_"));
    assert_eq!(first.len(), 4 + 64);

    let mut with_signal = descriptor(Vec::new());
    with_signal.injection_signals = vec!["signal".to_owned()];
    assert_ne!(
        first,
        derive_session_id(&with_signal).expect("tainted identity")
    );

    let snapshot =
        SessionSnapshot::new(descriptor(Vec::new()), vec![event()]).expect("clean snapshot");
    assert_eq!(snapshot.session_id, first);
    assert_eq!(snapshot.stage, PipelineStage::Ingested);
    assert_eq!(snapshot.verdict, Verdict::NeedsInput);
    assert!(!snapshot.is_final());
}

#[test]
fn frozen_status_vocabulary_serialization_is_exact() {
    assert_eq!(
        serde_json::to_value(Verdict::FixProven).expect("verdict"),
        serde_json::Value::String("FIX_PROVEN".to_owned())
    );
    assert_eq!(
        serde_json::to_value(BriefStatus::NeedsHumanInput).expect("brief status"),
        serde_json::Value::String("needs_human_input".to_owned())
    );
    assert_eq!(
        serde_json::to_value(InternalCheckStatus::VerifiedRed).expect("internal status"),
        serde_json::Value::String("verified_red".to_owned())
    );
    assert_eq!(Confidence::High.score(), 0.9);
    assert_eq!(Confidence::Medium.score(), 0.65);
    assert_eq!(Confidence::Low.score(), 0.35);
    assert_eq!(Confidence::Unknown.score(), 0.0);
}

#[test]
fn rejected_stage_transitions_fail_closed() {
    let mut snapshot =
        SessionSnapshot::new(descriptor(Vec::new()), vec![event()]).expect("clean snapshot");
    let digest = repro_anything::core::ports::DigestOutput {
        digest: repro_anything::contracts::digest::DigestResult {
            timestamp: "1970-01-01T00:00:00Z".to_owned(),
            events: Vec::new(),
            ranked_causes: Vec::new(),
            omitted: Vec::new(),
            verdict: Verdict::Inconclusive,
            unknowns: Vec::new(),
        },
        brief_status: BriefStatus::Complete,
        token_count: 40,
        unknowns: Vec::new(),
    };
    let digest_again = repro_anything::core::ports::DigestOutput {
        digest: repro_anything::contracts::digest::DigestResult {
            timestamp: "1970-01-01T00:00:00Z".to_owned(),
            events: Vec::new(),
            ranked_causes: Vec::new(),
            omitted: Vec::new(),
            verdict: Verdict::Inconclusive,
            unknowns: Vec::new(),
        },
        brief_status: BriefStatus::Complete,
        token_count: 40,
        unknowns: Vec::new(),
    };
    snapshot.apply_digest(digest, 4000).expect("first digest");
    assert_eq!(snapshot.stage, PipelineStage::Briefed);
    assert_eq!(
        snapshot.apply_digest(digest_again, 4000),
        Err(PipelineError::InvalidStage)
    );
}
