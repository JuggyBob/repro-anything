//! Independent checks of deterministic digest ranking and brief budgeting.

use std::collections::BTreeMap;

use repro_anything::contracts::config::Config;
use repro_anything::contracts::digest::{
    ANALYZE_CLOCK, DigestDimension, EvidenceTier, RankedCause,
};
use repro_anything::contracts::model::{
    AdapterId, ArtifactDescriptor, NormalizedEvent, ParseWarning,
};
use repro_anything::contracts::status::{BriefStatus, IngestStatus, Verdict};
use repro_anything::digest::{DigestError, build_brief, count_tokens, verify_embedded_asset};

const BRIEF_BUDGETS: [u32; 3] = [1000, 4000, 8000];

fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-digest".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 128,
        content_sha256: "b".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::<ParseWarning>::new(),
        injection_signals: signals,
    }
}

fn event(severity: &str, message: &str, source: &str) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: severity.to_owned(),
        message: message.to_owned(),
        source: source.to_owned(),
        trace_id: None,
        span_id: None,
        attributes: BTreeMap::new(),
    }
}

fn config(budget: u32) -> Config {
    Config {
        brief_token_budget: budget,
        ..Config::default()
    }
}

#[test]
fn embedded_vocabulary_and_token_accounting_are_frozen() {
    verify_embedded_asset().expect("embedded o200k vocabulary");
    assert_eq!(count_tokens("").expect("empty count"), 0);
    assert_eq!(count_tokens("hello world").expect("ascii count"), 2);
    let tier_events = vec![event("error", "assertion failed", "test")];
    let brief = build_brief(&descriptor(Vec::new()), &tier_events, &config(4000))
        .expect("deterministic brief");
    assert_eq!(brief.digest.timestamp, ANALYZE_CLOCK);
    assert!(!brief.text.is_empty());
}

#[test]
fn d1_to_d5_and_s0_to_s6_rank_verdict_first() {
    let mut proof = event("info", "recorded red→green reproduction", "proof");
    proof
        .attributes
        .insert("proof_verdict".to_owned(), "REPRODUCED".to_owned());
    let events = vec![
        event("info", "starting", "app"),
        event("warn", "latency anomaly", "app"),
        event("error", "request failed", "app"),
        event("error", "exception: ValueError", "app"),
        event("error", "assertion failed", "test"),
        proof,
    ];
    let brief = build_brief(&descriptor(Vec::new()), &events, &config(4000)).expect("ranked brief");
    assert_eq!(brief.digest.verdict, Verdict::Reproduced);

    let ranked: Vec<&RankedCause> = brief.digest.ranked_causes.iter().collect();
    assert_eq!(ranked.len(), 6);
    let tiers: Vec<EvidenceTier> = ranked.iter().map(|cause| cause.tier).collect();
    assert_eq!(
        tiers,
        vec![
            EvidenceTier::S6,
            EvidenceTier::S5,
            EvidenceTier::S4,
            EvidenceTier::S3,
            EvidenceTier::S2,
            EvidenceTier::S1,
        ]
    );
    assert_eq!(ranked[0].event_id, "event-000006");
    for cause in &ranked {
        assert_eq!(cause.dimensions.len(), 5);
        assert!(cause.dimensions.iter().all(|score| score.score <= 3));
        assert!(!cause.reasons.is_empty());
    }
    assert_eq!(ranked[0].dimensions[0].dimension, DigestDimension::D1);
    assert_eq!(ranked[0].dimensions[4].dimension, DigestDimension::D5);
}

#[test]
fn identical_tiers_break_ties_by_event_id() {
    let events = vec![
        event("error", "assertion failed", "test"),
        event("error", "assertion failed", "test"),
        event("error", "request failed", "app"),
    ];
    let first = build_brief(&descriptor(Vec::new()), &events, &config(4000)).expect("first brief");
    let second =
        build_brief(&descriptor(Vec::new()), &events, &config(4000)).expect("second brief");
    assert_eq!(first, second);
    assert_eq!(first.digest.ranked_causes[0].event_id, "event-000001");
    assert_eq!(first.digest.ranked_causes[1].event_id, "event-000002");
    assert_eq!(first.digest.ranked_causes[2].event_id, "event-000003");
    assert_eq!(first.digest.verdict, Verdict::Inconclusive);
}

#[test]
fn every_omitted_item_carries_a_reason() {
    let events: Vec<NormalizedEvent> = (0..3)
        .map(|index| {
            event(
                "error",
                &format!("failure detail {index} ").repeat(500),
                "app",
            )
        })
        .collect();
    let brief =
        build_brief(&descriptor(Vec::new()), &events, &config(1000)).expect("bounded brief");
    assert!(!brief.digest.omitted.is_empty());
    assert!(
        brief
            .digest
            .omitted
            .iter()
            .all(|item| item.contains("omitted because"))
    );
    assert!(brief.token_count <= 1000);
    assert_eq!(brief.status, BriefStatus::Partial);
    assert!(brief.truncated);
}

#[test]
fn all_three_frozen_brief_budgets_are_deterministic() {
    let events = vec![
        event("info", "service started", "app"),
        event("error", "request failed", "app"),
        event("error", "assertion failed: expected 1, actual 2", "test"),
        event("error", "exception: ValueError", "app"),
    ];
    for budget in BRIEF_BUDGETS {
        let first =
            build_brief(&descriptor(Vec::new()), &events, &config(budget)).expect("first brief");
        let second =
            build_brief(&descriptor(Vec::new()), &events, &config(budget)).expect("second brief");
        assert_eq!(first, second, "budget {budget}");
        assert!(first.token_count <= budget as usize, "budget {budget}");
        assert!(first.context_tokens <= 8000);
        assert_eq!(first.digest.timestamp, ANALYZE_CLOCK);
        assert_eq!(first.digest.ranked_causes[0].tier, EvidenceTier::S5);
    }
}

#[test]
fn taint_is_a_terminal_honest_result() {
    let brief = build_brief(
        &descriptor(vec!["instruction-like artifact text".to_owned()]),
        &[event("error", "assertion failed", "test")],
        &config(4000),
    )
    .expect("tainted brief");
    assert_eq!(brief.digest.verdict, Verdict::Blocked);
    assert_eq!(brief.status, BriefStatus::NeedsHumanInput);
    assert!(brief.state.taint_blocked);
    assert!(brief.state.requires_fresh_session);
    assert_eq!(brief.state.approval_token, None);
    assert!(brief.digest.ranked_causes.is_empty());
    assert!(!brief.digest.omitted.is_empty());
}

#[test]
fn unsupported_and_insufficient_inputs_are_honest() {
    let mut unsupported = descriptor(Vec::new());
    unsupported.adapter = AdapterId::None;
    let brief = build_brief(
        &unsupported,
        &[event("error", "failure", "app")],
        &config(4000),
    )
    .expect("unsupported brief");
    assert_eq!(brief.digest.verdict, Verdict::Unsupported);
    assert_eq!(brief.status, BriefStatus::Insufficient);

    let insufficient =
        build_brief(&descriptor(Vec::new()), &[], &config(4000)).expect("insufficient brief");
    assert_eq!(insufficient.digest.verdict, Verdict::NeedsInput);
    assert_eq!(insufficient.status, BriefStatus::Insufficient);
    assert!(!insufficient.truncated);
}

#[test]
fn truncated_ingestion_is_reported_not_hidden() {
    let mut input = descriptor(Vec::new());
    input.truncated = true;
    let brief = build_brief(
        &input,
        &[event("error", "assertion failed", "test")],
        &config(4000),
    )
    .expect("partial brief");
    assert_eq!(brief.status, BriefStatus::Partial);
    assert!(brief.truncated);
    assert!(
        brief
            .digest
            .unknowns
            .iter()
            .any(|unknown| unknown.contains("truncated"))
    );
}

#[test]
fn configuration_that_relaxes_a_frozen_invariant_is_refused() {
    let candidates = [
        Config {
            brief_token_budget: 2000,
            ..Config::default()
        },
        Config {
            context_token_budget: 4000,
            ..Config::default()
        },
        Config {
            redaction: false,
            ..Config::default()
        },
        Config {
            llm_rerank: true,
            ..Config::default()
        },
    ];
    for candidate in candidates {
        assert_eq!(
            build_brief(
                &descriptor(Vec::new()),
                &[event("error", "failure", "app")],
                &candidate
            ),
            Err(DigestError::InvalidConfig)
        );
    }
}
