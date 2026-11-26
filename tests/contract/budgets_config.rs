#![forbid(unsafe_code)]

//! Frozen budgets, limit behavior, configuration precedence, and the closed
//! runner catalogue.

use repro_anything::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use repro_anything::contracts::session::SessionState;
use repro_anything::security as sec;

use crate::helpers::{field, json, string_array};

fn budget(name: &str) -> u64 {
    field(&json("contracts/budgets.json"), name)
        .as_u64()
        .unwrap_or_else(|| panic!("fail-closed: budget {name} is not an integer"))
}

#[test]
fn frozen_budget_values_match_the_product_constants() {
    assert!(sec::budgets_are_frozen());
    assert_eq!(budget("artifactBytes"), sec::ARTIFACT_BYTES);
    assert_eq!(budget("zipDecompressedBytes"), sec::ZIP_DECOMPRESSED_BYTES);
    assert_eq!(budget("zipEntryBytes"), sec::ZIP_ENTRY_BYTES);
    assert_eq!(budget("zipEntries"), sec::ZIP_ENTRIES);
    assert_eq!(budget("lineBytes"), sec::LINE_BYTES);
    assert_eq!(budget("contextTokens"), sec::CONTEXT_TOKENS as u64);
    assert_eq!(budget("capturedBytes"), sec::CAPTURED_BYTES);
    assert_eq!(budget("emittedBytes"), sec::EMITTED_BYTES);
    assert_eq!(budget("runnerSeconds"), sec::RUNNER_SECONDS);
    assert_eq!(budget("hardTotalSeconds"), sec::HARD_TOTAL_SECONDS);
    assert_eq!(budget("maxSpawns"), sec::MAX_SPAWNS as u64);
    assert_eq!(
        budget("proofRepeatsPerSide"),
        sec::PROOF_REPEATS_PER_SIDE as u64
    );
    let budgets_document = json("contracts/budgets.json");
    let mode = field(&budgets_document, "workspaceModeOctal")
        .as_str()
        .expect("workspace mode");
    assert_eq!(u32::from_str_radix(mode, 8).unwrap(), sec::WORKSPACE_MODE);
    assert_eq!(sec::FROZEN_CLOCK, "1970-01-01T00:00:00Z");
    // Cross-check frozen invariant constants against the machine-readable
    // authority instead of asserting compile-time literals.
    let config = json("contracts/config-schema.json");
    let properties = field(&config, "properties");
    assert_eq!(
        field(field(properties, "redaction"), "const").as_bool(),
        Some(sec::REDACTION_FROZEN),
        "redaction freeze drifted from config-schema.json"
    );
    assert_eq!(
        field(field(properties, "llm_rerank"), "const").as_bool(),
        Some(sec::LLM_RERANK_FROZEN),
        "llm_rerank freeze drifted from config-schema.json"
    );
    assert_eq!(
        field(&budgets_document, "onLimit")
            .get("truncated")
            .and_then(|value| value.as_bool()),
        Some(sec::ON_LIMIT_TRUNCATED),
        "limit truncation invariant drifted from budgets.json"
    );
}

#[test]
fn limit_hits_truncate_and_emit_a_bounded_warning() {
    let limit = sec::ARTIFACT_BYTES;
    assert_eq!(
        sec::check_limit(limit, limit),
        sec::limits::LimitOutcome::Within
    );
    assert_eq!(
        sec::check_limit(limit + 1, limit),
        sec::limits::LimitOutcome::Hit { limit }
    );
    let warning = sec::limit_warning("artifact_bytes", Some(limit));
    assert_eq!(warning.code, "artifact_bytes");
    assert_eq!(warning.limit, Some(limit));
    assert!(warning.message.len() <= 8192);
    let budgets_document = json("contracts/budgets.json");
    let on_limit = field(&budgets_document, "onLimit");
    assert_eq!(
        on_limit.get("truncated").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        on_limit.get("warning").and_then(|v| v.as_str()),
        Some("ParseWarning")
    );
}

#[test]
fn only_three_brief_token_budgets_are_admitted() {
    let budgets = field(&json("contracts/budgets.json"), "briefTokenBudgets")
        .as_array()
        .expect("brief budget array")
        .iter()
        .map(|value| value.as_u64().expect("integer budget"))
        .collect::<Vec<_>>();
    assert_eq!(budgets, vec![1000, 4000, 8000]);
    let config_document = json("contracts/config-schema.json");
    let accepted = field(&config_document, "properties");
    let enum_values = field(field(accepted, "brief_token_budget"), "enum")
        .as_array()
        .expect("brief budget enum");
    let labels: Vec<i64> = enum_values
        .iter()
        .map(|value| value.as_i64().expect("integer budget"))
        .collect();
    assert_eq!(labels, vec![1000, 4000, 8000]);
    assert_eq!(sec::BRIEF_TOKEN_BUDGETS, [1000, 4000, 8000]);
    assert_eq!(sec::DEFAULT_BRIEF_TOKEN_BUDGET, 4000);
    for allowed in [1000, 4000, 8000] {
        assert!(sec::brief_budget_allowed(allowed));
    }
    for rejected in [0, 999, 5000, 8001, u32::MAX] {
        assert!(!sec::brief_budget_allowed(rejected));
    }
}

#[test]
fn configuration_precedence_is_frozen() {
    let config = json("contracts/config-schema.json");
    assert_eq!(
        string_array(&config, "precedence"),
        vec![
            "flags",
            "REPRO_* environment",
            "project TOML",
            "user TOML",
            "defaults"
        ]
    );
    assert_eq!(
        field(&config, "projectFile").as_str(),
        Some(".repro-anything.toml")
    );
    let user = field(&config, "userFile");
    assert_eq!(
        user.get("platformConfigDirectory")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        string_array(user, "components"),
        vec!["repro-anything", "config.toml"]
    );
}

#[test]
fn configuration_properties_are_locked_and_cannot_relax_security() {
    let config = json("contracts/config-schema.json");
    let properties = field(&config, "properties");
    let mut names: Vec<&String> = properties
        .as_object()
        .expect("properties object")
        .keys()
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "brief_token_budget",
            "context_token_budget",
            "llm_rerank",
            "redaction"
        ]
    );
    assert_eq!(
        field(field(properties, "context_token_budget"), "const").as_u64(),
        Some(8000)
    );
    assert_eq!(
        field(field(properties, "redaction"), "const").as_bool(),
        Some(true)
    );
    assert_eq!(
        field(field(properties, "llm_rerank"), "const").as_bool(),
        Some(false)
    );
    assert_eq!(
        config.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        string_array(&config, "forbiddenConfiguration"),
        vec![
            "executable path",
            "shell",
            "URL",
            "redaction relaxation",
            "path escape"
        ]
    );
    let usage = field(&config, "usageError");
    assert_eq!(
        usage.get("flag").and_then(|v| v.as_str()),
        Some("--llm-rerank")
    );
    assert_eq!(usage.get("exitCode").and_then(|v| v.as_u64()), Some(2));
}

#[test]
fn configuration_environment_mapping_is_frozen() {
    let config = json("contracts/config-schema.json");
    let env = field(&config, "environment");
    assert_eq!(
        field(env, "REPRO_BRIEF_TOKEN_BUDGET").as_str(),
        Some("brief_token_budget")
    );
    assert_eq!(
        field(env, "REPRO_CONTEXT_TOKEN_BUDGET").as_str(),
        Some("context_token_budget")
    );
    let names: Vec<&String> = env
        .as_object()
        .expect("environment object")
        .keys()
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.iter().all(|name| name.starts_with("REPRO_")));
}

#[test]
fn runner_catalogue_is_closed_and_matches_the_product() {
    let catalogue = json("contracts/runner-catalog.json");
    assert_eq!(
        catalogue.get("closedCatalogue").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        catalogue
            .get("additionalProvidersAllowed")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(field(&catalogue, "runnerCount").as_u64(), Some(3));
    let runners = field(&catalogue, "runners").as_array().expect("runners");
    assert_eq!(runners.len(), 3);
    let ids: Vec<&str> = runners
        .iter()
        .map(|runner| field(runner, "id").as_str().expect("runner id"))
        .collect();
    assert_eq!(
        ids,
        vec!["cargo-test", "cargo-nextest", "pinned-test-runner"]
    );
    for runner in runners {
        assert_eq!(runner.get("noShell").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            runner
                .get("rejectArtifactDerivedProgramOrArgv")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        let provenance = string_array(runner, "provenance");
        assert_eq!(provenance, vec!["template", "caller"]);
    }
    let forbidden = field(&catalogue, "forbidden");
    for key in [
        "additionalRunner",
        "shellProgram",
        "artifactDerivedProgram",
        "artifactDerivedArgument",
        "artifactProvenance",
        "uncontainedPath",
    ] {
        assert_eq!(forbidden.get(key).and_then(|v| v.as_bool()), Some(true));
    }
}

#[test]
fn executor_environment_and_caps_match_the_frozen_catalogue() {
    let catalogue = json("contracts/runner-catalog.json");
    let policy = field(&catalogue, "commonPolicy");
    assert_eq!(
        policy
            .get("absolutePathResolutionRequired")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(policy.get("envClear").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(field(policy, "stdin").as_str(), Some("null"));
    assert_eq!(
        policy.get("oneArgPerToken").and_then(|v| v.as_bool()),
        Some(true)
    );
    let allow = field(field(policy, "environmentAllowList"), "exact");
    let allow_labels: Vec<&str> = allow
        .as_array()
        .expect("allow list")
        .iter()
        .map(|value| value.as_str().expect("allow key"))
        .collect();
    assert_eq!(
        allow_labels,
        vec![
            "PATH",
            "HOME",
            "USERPROFILE",
            "TMPDIR",
            "TEMP",
            "TZ",
            "RUSTUP_TOOLCHAIN",
            "CARGO_HOME"
        ]
    );
    // PATH is not copied from the caller: `build_std_command` pins it to the
    // product directory. Every other frozen allow key is the product list.
    let mut copied: Vec<&str> = allow_labels
        .iter()
        .copied()
        .filter(|key| *key != "PATH")
        .collect();
    // LANG is admitted by the contract's `prefix` rule and is carried as an
    // exact key by the product allow-list.
    let prefix_values = field(field(policy, "environmentAllowList"), "prefix")
        .as_array()
        .expect("allow-list prefixes")
        .iter()
        .map(|value| value.as_str().expect("prefix"))
        .collect::<Vec<_>>();
    assert_eq!(prefix_values, vec!["LC_", "LANG"]);
    if !copied.contains(&"LANG") {
        copied.push("LANG");
    }
    assert_eq!(sec::ENV_ALLOW_LIST.len(), copied.len());
    for key in &copied {
        assert!(
            sec::ENV_ALLOW_LIST.contains(key),
            "allow-list set drifted at {key}"
        );
    }
    let exe = std::env::current_exe().expect("current test executable");
    let catalogue = sec::RunnerCatalogue::new(exe.clone(), exe.clone(), exe).expect("catalogue");
    let spec = CommandSpec {
        runner: RunnerKind::CargoTest,
        argv: vec!["test".to_owned(), "--locked".to_owned()],
        command_provenance: CommandProvenance::Template,
    };
    let validated = sec::validate_command(&spec, &catalogue, &SessionState::default())
        .expect("valid frozen command");
    let root = std::env::temp_dir().join(format!("repro-contract-env-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("create pinned product directory");
    let mut budget = sec::SpawnBudget::new();
    let (_command, _index, keys) =
        sec::build_std_command(&validated, &root, &mut budget).expect("build command");
    std::fs::remove_dir_all(&root).expect("remove pinned product directory");
    assert!(keys.iter().any(|key| key == "PATH"), "PATH was not pinned");
    let denied = field(policy, "environmentDenyList")
        .as_array()
        .expect("deny list")
        .iter()
        .map(|value| value.as_str().expect("deny key"))
        .collect::<Vec<_>>();
    assert_eq!(
        denied,
        vec![
            "BASH_ENV",
            "ENV",
            "CDPATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES"
        ]
    );
    for key in denied {
        assert!(
            sec::ENV_DENY_LIST.contains(&key),
            "product dropped deny key {key}"
        );
    }
    let caps = field(policy, "caps");
    assert_eq!(
        field(caps, "capturedBytes").as_u64(),
        Some(sec::CAPTURED_BYTES)
    );
    assert_eq!(
        field(caps, "emittedBytes").as_u64(),
        Some(sec::EMITTED_BYTES)
    );
    assert_eq!(
        field(caps, "maxSpawns").as_u64(),
        Some(sec::MAX_SPAWNS as u64)
    );
    assert_eq!(
        field(caps, "runnerTimeoutSeconds").as_u64(),
        Some(sec::RUNNER_SECONDS)
    );
    assert_eq!(
        field(caps, "hardTotalSeconds").as_u64(),
        Some(sec::HARD_TOTAL_SECONDS)
    );
}
