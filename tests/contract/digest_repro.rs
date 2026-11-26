#![forbid(unsafe_code)]

//! Digest semantics (D1–D5, S0–S6, frozen clock) and the reproduction spec
//! (provenance, ddmin, bisect, escaped literals).

use repro_anything::contracts::digest::{
    ANALYZE_CLOCK, DIGEST_SEMANTICS_FROZEN, DigestDimension, EvidenceTier,
};
use repro_anything::contracts::repro::{Bisect, CommandProvenance, Ddmin, RunnerKind};
use repro_anything::contracts::session::SessionState;
use repro_anything::security as sec;

use crate::helpers::{field, json, string_array};

#[test]
fn digest_dimensions_and_tiers_are_frozen() {
    let digest = json("contracts/digest-contract.json");
    assert_eq!(
        field(&digest, "clock").as_str(),
        Some("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        digest.get("deterministic").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        string_array(&digest, "forbiddenAnalyzeCalls"),
        vec!["SystemTime::now", "randomness", "network"]
    );
    let dimensions = field(&digest, "dimensions").as_array().expect("dimensions");
    assert_eq!(dimensions.len(), 5);
    let expected_dimensions = [
        ("D1", "failure signature and temporal ordering"),
        ("D2", "causal proximity in the event/dependency graph"),
        ("D3", "anomaly or deviation from nearby/baseline behavior"),
        ("D4", "reproduction relevance"),
        ("D5", "fix leverage and verification actionability"),
    ];
    for (entry, (id, meaning)) in dimensions.iter().zip(expected_dimensions.iter()) {
        assert_eq!(field(entry, "id").as_str(), Some(*id));
        assert_eq!(field(entry, "meaning").as_str(), Some(*meaning));
    }
    let tiers = field(&digest, "tiers").as_array().expect("tiers");
    assert_eq!(tiers.len(), 7);
    let expected_tiers = [
        ("S0", "metadata/context only"),
        ("S1", "informational log"),
        ("S2", "warning or anomaly"),
        ("S3", "error event"),
        ("S4", "exception/failure signature"),
        ("S5", "assertion or test failure"),
        ("S6", "recorded reproduction or red→green proof"),
    ];
    for (entry, (id, meaning)) in tiers.iter().zip(expected_tiers.iter()) {
        assert_eq!(field(entry, "id").as_str(), Some(*id));
        assert_eq!(field(entry, "meaning").as_str(), Some(*meaning));
    }
}

#[test]
fn ranking_rules_are_verdict_first_and_fully_explained() {
    let digest = json("contracts/digest-contract.json");
    let ranking = field(&digest, "ranking");
    assert_eq!(
        ranking.get("verdictFirst").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        ranking
            .get("reasonRequiredForEverySelectedAndOmittedItem")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let range = field(ranking, "dimensionScoreRange")
        .as_array()
        .expect("score range");
    assert_eq!(range[0].as_u64(), Some(0));
    assert_eq!(range[1].as_u64(), Some(3));
    assert_eq!(
        string_array(ranking, "sortKey"),
        vec![
            "tier descending",
            "D4 descending",
            "D2 descending",
            "D3 descending",
            "D1 descending",
            "D5 descending",
            "eventId ascending"
        ]
    );
    assert_eq!(
        field(ranking, "tieBreak").as_str(),
        Some("stable eventId ascending")
    );
}

#[test]
fn product_digest_types_match_the_frozen_meanings_and_clock() {
    let digest_contract = json("contracts/digest-contract.json");
    assert_eq!(
        DIGEST_SEMANTICS_FROZEN,
        field(&digest_contract, "frozen")
            .as_bool()
            .expect("frozen digest semantics"),
        "product digest semantics drifted from digest-contract.json"
    );
    assert_eq!(
        ANALYZE_CLOCK,
        field(&digest_contract, "clock")
            .as_str()
            .expect("frozen clock")
    );
    let dimensions = [
        (
            DigestDimension::D1,
            "failure signature and temporal ordering",
        ),
        (
            DigestDimension::D2,
            "causal proximity in the event/dependency graph",
        ),
        (
            DigestDimension::D3,
            "anomaly or deviation from nearby/baseline behavior",
        ),
        (DigestDimension::D4, "reproduction relevance"),
        (
            DigestDimension::D5,
            "fix leverage and verification actionability",
        ),
    ];
    for (dimension, meaning) in dimensions {
        assert_eq!(dimension.meaning(), meaning);
        assert_eq!(
            serde_json::to_value(dimension).unwrap().as_str().unwrap(),
            format!("{dimension:?}")
        );
    }
    let tiers = [
        (EvidenceTier::S0, "metadata/context only"),
        (EvidenceTier::S1, "informational log"),
        (EvidenceTier::S2, "warning or anomaly"),
        (EvidenceTier::S3, "error event"),
        (EvidenceTier::S4, "exception/failure signature"),
        (EvidenceTier::S5, "assertion or test failure"),
        (EvidenceTier::S6, "recorded reproduction or red→green proof"),
    ];
    for (tier, meaning) in tiers {
        assert_eq!(tier.meaning(), meaning);
        assert_eq!(
            serde_json::to_value(tier).unwrap().as_str().unwrap(),
            format!("{tier:?}")
        );
    }
    assert_eq!(EvidenceTier::S0.ordinal(), 0);
    assert_eq!(EvidenceTier::S6.ordinal(), 6);
}

#[test]
fn repro_spec_schema_is_frozen() {
    let spec = json("contracts/repro-spec.json");
    let root = field(&spec, "reproSpec");
    assert_eq!(
        string_array(root, "required"),
        vec![
            "contractVersion",
            "sessionId",
            "artifactId",
            "signature",
            "checkCommand",
            "generatedFiles",
            "unknowns"
        ]
    );
    let defs = field(&spec, "$defs");
    let command = field(defs, "commandSpec");
    assert_eq!(
        string_array(command, "required"),
        vec!["runner", "argv", "commandProvenance"]
    );
    let runners = field(field(command, "properties"), "runner");
    assert_eq!(
        field(runners, "enum")
            .as_array()
            .expect("runner enum")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["cargo-test", "cargo-nextest", "pinned-test-runner"]
    );
    let provenance = field(field(command, "properties"), "commandProvenance");
    assert_eq!(
        field(provenance, "enum")
            .as_array()
            .expect("provenance enum")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["template", "caller"]
    );
    assert!(
        field(command, "description")
            .as_str()
            .unwrap()
            .contains("artifact provenance is rejected"),
        "fail-closed: commandSpec must reject artifact provenance"
    );
    let ddmin = field(defs, "ddmin");
    assert_eq!(
        field(field(ddmin, "properties"), "bounded")
            .get("const")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let bisect = field(defs, "bisect");
    let props = field(bisect, "properties");
    for key in [
        "detachedWorktree",
        "hooksDisabled",
        "networkDisabled",
        "scriptOutsideWorktree",
    ] {
        assert_eq!(
            field(props, key).get("const").and_then(|v| v.as_bool()),
            Some(true)
        );
    }
    let file = field(defs, "generatedFile");
    assert_eq!(string_array(file, "required"), vec!["path", "content"]);
}

#[test]
fn provenance_rejects_artifact_in_contract_and_product() {
    for runner in [
        RunnerKind::CargoTest,
        RunnerKind::CargoNextest,
        RunnerKind::PinnedTestRunner,
    ] {
        assert_eq!(
            serde_json::to_value(runner).unwrap().as_str().unwrap(),
            match runner {
                RunnerKind::CargoTest => "cargo-test",
                RunnerKind::CargoNextest => "cargo-nextest",
                RunnerKind::PinnedTestRunner => "pinned-test-runner",
            }
        );
    }
    assert_eq!(
        serde_json::to_value(CommandProvenance::Template)
            .unwrap()
            .as_str(),
        Some("template")
    );
    assert_eq!(
        serde_json::to_value(CommandProvenance::Caller)
            .unwrap()
            .as_str(),
        Some("caller")
    );
    assert!(sec::validate_provenance_str("template").is_ok());
    assert!(sec::validate_provenance_str("caller").is_ok());
    assert!(sec::validate_provenance_str("artifact").is_err());
}

#[test]
fn ddmin_and_bisect_structs_pin_the_frozen_hardening_flags() {
    let ddmin = Ddmin {
        bounded: true,
        input_sha256: "0".repeat(64),
        output_sha256: "1".repeat(64),
    };
    let encoded = serde_json::to_value(&ddmin).unwrap();
    assert_eq!(encoded["bounded"].as_bool(), Some(true));
    assert_eq!(
        sec::check_limit(sec::MAX_SPAWNS as u64, sec::MAX_SPAWNS as u64),
        sec::limits::LimitOutcome::Within
    );

    let bisect = Bisect {
        detached_worktree: true,
        hooks_disabled: true,
        network_disabled: true,
        script_outside_worktree: true,
    };
    assert!(bisect.detached_worktree);
    assert!(bisect.hooks_disabled);
    assert!(bisect.network_disabled);
    assert!(bisect.script_outside_worktree);
    let mut state = SessionState::tainted();
    assert!(state.taint_blocked);
    state.reset();
    assert!(!state.taint_blocked);
}
