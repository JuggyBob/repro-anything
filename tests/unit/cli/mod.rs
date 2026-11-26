//! Independent static tests for the frozen CLI surface contract.
//!
//! Process-level `--help`, exit-code, containment and provenance probes are
//! added after the `cli` owner publishes the binary; no private API is guessed.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::common::{cli_contract, field, field_array, field_str, int_set, str_set};

const COMMANDS: [&str; 13] = [
    "detect", "ingest", "inspect", "validate", "brief", "repro", "verify", "gate", "run", "mcp",
    "setup", "doctor", "config",
];

fn command<'a>(commands: &'a Map<String, Value>, name: &str) -> &'a Value {
    commands
        .get(name)
        .unwrap_or_else(|| panic!("frozen CLI command {name} is missing"))
}

fn flag<'a>(cmd: &'a Value, name: &str) -> &'a Value {
    field_array(cmd, "flags")
        .iter()
        .find(|entry| field_str(entry, "name") == name)
        .unwrap_or_else(|| panic!("frozen flag --{name} is missing"))
}

fn flags_of(cmd: &Value) -> &[Value] {
    static EMPTY: [Value; 0] = [];
    cmd.get("flags")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&EMPTY)
}

fn flag_names(cmd: &Value) -> BTreeSet<&str> {
    flags_of(cmd)
        .iter()
        .map(|entry| field_str(entry, "name"))
        .collect()
}

fn positional_names(cmd: &Value) -> BTreeSet<&str> {
    str_set(field_array(cmd, "positionals"))
        .into_iter()
        .collect()
}

#[test]
fn cli_contract_lists_exactly_thirteen_frozen_commands() {
    let object = field_object_commands();
    let names: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = COMMANDS.into_iter().collect();
    assert_eq!(names, expected);
    assert_eq!(object.len(), 13);
}

fn field_object_commands() -> Map<String, Value> {
    super::common::field_object(&cli_contract(), "commands").clone()
}

#[test]
fn every_command_has_frozen_positionals_and_flags() {
    let commands = field_object_commands();
    let expected: [(&str, &[&str], &[&str]); 13] = [
        ("detect", &[], &["input", "stdin", "adapter"]),
        ("ingest", &[], &["input", "stdin", "adapter"]),
        ("inspect", &["sessionId"], &["span"]),
        ("validate", &[], &["input", "stdin"]),
        ("brief", &["sessionId"], &["budget", "llm-rerank"]),
        ("repro", &["sessionId"], &["output"]),
        (
            "verify",
            &["sessionId"],
            &["check-command", "fix-command", "repeats"],
        ),
        ("gate", &["sessionId"], &["profile"]),
        ("run", &["sessionId"], &["check-command"]),
        ("mcp", &[], &[]),
        ("setup", &["harness"], &["version"]),
        ("doctor", &[], &[]),
        ("config", &["action"], &[]),
    ];
    for (name, positionals, flags) in expected {
        let cmd = command(&commands, name);
        assert_eq!(
            positional_names(cmd),
            positionals.iter().copied().collect(),
            "{name} positionals"
        );
        assert_eq!(
            flag_names(cmd),
            flags.iter().copied().collect(),
            "{name} flags"
        );
    }
}

#[test]
fn common_flags_are_exactly_frozen() {
    let contract = cli_contract();
    let common = field_array(&contract, "commonFlags");
    assert_eq!(common.len(), 3);
    assert_eq!(field_str(&common[0], "name"), "workspace");
    assert_eq!(field_str(&common[0], "value"), "relative-path");
    assert_eq!(field_str(&common[1], "name"), "config");
    assert_eq!(field_str(&common[1], "value"), "relative-path");
    assert_eq!(field_str(&common[2], "name"), "format");
    assert_eq!(
        str_set(field_array(&common[2], "values")),
        ["json", "text"].into_iter().collect()
    );
}

#[test]
fn forbidden_flags_are_absent_from_every_command() {
    let contract = cli_contract();
    let forbidden = str_set(field_array(&contract, "forbiddenFlags"));
    let expected: BTreeSet<&str> = [
        "--allow-shell",
        "--no-redact",
        "--include-pii",
        "--allow-local-db",
    ]
    .into_iter()
    .collect();
    assert_eq!(forbidden, expected);
    for (name, cmd) in &field_object_commands() {
        let flags = flags_of(cmd);
        assert_eq!(
            flags.len(),
            flag_names(cmd).len(),
            "{name} duplicate flag names"
        );
        for flag in flags {
            let flag_name = field_str(flag, "name");
            let rendered = format!("--{flag_name}");
            assert!(
                !forbidden.contains(rendered.as_str()),
                "{name} exposes {rendered}"
            );
        }
    }
}

#[test]
fn exit_codes_are_frozen_zero_through_four() {
    let contract = cli_contract();
    let codes = field_array(&contract, "exitCodes");
    assert_eq!(codes.len(), 5);
    let observed: BTreeSet<i64> = codes
        .iter()
        .map(|entry| entry["code"].as_i64().unwrap())
        .collect();
    assert_eq!(observed, [0, 1, 2, 3, 4].into_iter().collect());
    assert_eq!(
        field_str(&codes[2], "meaning"),
        "usage/configuration/path/provenance/security refusal or canonical BLOCKED"
    );
}

#[test]
fn inspector_client_exit_codes_are_distinct_from_product_codes() {
    let contract = cli_contract();
    assert_eq!(
        field(&contract, "inspectorCodesAreNotProductCodes").as_bool(),
        Some(true)
    );
    let inspector: BTreeSet<i64> = field_array(&contract, "inspectorClientExitCodes")
        .iter()
        .map(|entry| entry["code"].as_i64().unwrap())
        .collect();
    let product: BTreeSet<i64> = field_array(&contract, "exitCodes")
        .iter()
        .map(|entry| entry["code"].as_i64().unwrap())
        .collect();
    assert_eq!(inspector, [4, 5, 6, 10].into_iter().collect());
    let overlap: BTreeSet<i64> = inspector.intersection(&product).copied().collect();
    assert_eq!(overlap, [4].into_iter().collect());
}

#[test]
fn balanced_llm_rerank_is_a_usage_error_two() {
    let commands = field_object_commands();
    let brief = command(&commands, "brief");
    let llm_rerank = flag(brief, "llm-rerank");
    assert_eq!(field_str(llm_rerank, "value"), "boolean");
    assert_eq!(field(llm_rerank, "balancedModeExitCode").as_u64(), Some(2));
    let budget = flag(brief, "budget");
    assert_eq!(
        int_set(field_array(budget, "values")),
        [1000, 4000, 8000].into_iter().collect()
    );
    assert_eq!(field(budget, "default").as_u64(), Some(4000));
}

#[test]
fn path_valued_flags_never_accept_absolute_paths_shells_or_urls() {
    let commands = field_object_commands();
    for (name, cmd) in &commands {
        for entry in flags_of(cmd) {
            let rendered = format!("{name}.{}", field_str(entry, "name"));
            if let Some(value) = entry.get("value").and_then(Value::as_str) {
                assert!(
                    !matches!(value, "absolute-path" | "shell" | "url" | "executable"),
                    "{rendered}={value}"
                );
            }
        }
        if let Some(trailing) = entry_trailing(cmd) {
            assert_eq!(trailing, "caller argv through closed catalogue");
        }
    }
    let contract = cli_contract();
    for entry in field_array(&contract, "commonFlags") {
        let name = field_str(entry, "name");
        match entry.get("value").and_then(Value::as_str) {
            Some(value) => assert_eq!(value, "relative-path", "common flag {name}"),
            None => {
                assert_eq!(name, "format");
                assert_eq!(
                    str_set(field_array(entry, "values")),
                    ["json", "text"].into_iter().collect()
                );
            }
        }
    }
}

fn entry_trailing(cmd: &Value) -> Option<&str> {
    cmd.get("trailingArgv").and_then(Value::as_str)
}

#[test]
fn setup_and_config_are_schema_bounded_without_execution_keys() {
    let commands = field_object_commands();
    let setup = command(&commands, "setup");
    assert_eq!(
        str_set(field_array(setup, "harnessValues")),
        ["claude-code", "codex", "gemini-cli", "opencode"]
            .into_iter()
            .collect()
    );
    assert_eq!(field_str(flag(setup, "version"), "value"), "exact-version");
    assert_eq!(
        field(flag(setup, "version"), "required").as_bool(),
        Some(true)
    );
    let mcp = command(&commands, "mcp");
    assert_eq!(
        str_set(field_array(mcp, "forbidden")),
        ["artifact", "network", "path"].into_iter().collect()
    );
    let doctor = command(&commands, "doctor");
    assert_eq!(field(doctor, "mutatingFlagsAllowed").as_bool(), Some(false));
    let config = command(&commands, "config");
    assert_eq!(
        str_set(field_array(config, "actions")),
        ["get <key>", "set <key> <value>", "validate"]
            .into_iter()
            .collect()
    );
    assert_eq!(
        str_set(field_array(config, "allowedKeys")),
        [
            "brief_token_budget",
            "context_token_budget",
            "llm_rerank",
            "redaction",
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn verify_repeats_and_adapter_selection_are_bounded() {
    let commands = field_object_commands();
    let verify = command(&commands, "verify");
    let repeats = flag(verify, "repeats");
    assert_eq!(field(repeats, "minimum").as_u64(), Some(1));
    assert_eq!(field(repeats, "maximum").as_u64(), Some(20));
    assert_eq!(field(repeats, "default").as_u64(), Some(3));
    for name in ["detect", "ingest"] {
        let cmd = command(&commands, name);
        let input = flag(cmd, "input");
        let stdin = flag(cmd, "stdin");
        assert_eq!(field_str(input, "value"), "path");
        assert_eq!(field_str(stdin, "value"), "boolean");
        assert_eq!(
            str_set(field_array(input, "requiredGroup")),
            ["input", "stdin"].into_iter().collect()
        );
        assert_eq!(
            str_set(field_array(stdin, "requiredGroup")),
            ["input", "stdin"].into_iter().collect()
        );
    }
}
