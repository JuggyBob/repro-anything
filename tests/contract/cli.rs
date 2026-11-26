#![forbid(unsafe_code)]

//! Frozen CLI surface: commands, flags, exit codes, and observable behavior of
//! the compiled binary.

use std::process::Command;

use crate::helpers::{field, json, string_array};

const COMMANDS: &[&str] = &[
    "detect", "ingest", "inspect", "validate", "brief", "repro", "verify", "gate", "run", "mcp",
    "setup", "doctor", "config",
];
const FORBIDDEN_FLAGS: &[&str] = &[
    "--allow-shell",
    "--no-redact",
    "--include-pii",
    "--allow-local-db",
];

fn contract() -> serde_json::Value {
    json("contracts/cli-contract.json")
}

#[test]
fn command_set_is_exactly_thirteen_frozen_commands() {
    let cli = contract();
    let commands = field(&cli, "commands")
        .as_object()
        .expect("commands object");
    assert_eq!(commands.len(), 13);
    for name in COMMANDS {
        assert!(
            commands.contains_key(*name),
            "fail-closed: frozen CLI command {name:?} is missing"
        );
    }
}

#[test]
fn common_flags_and_forbidden_flags_are_frozen() {
    let cli = contract();
    let common = field(&cli, "commonFlags").as_array().expect("common flags");
    let names: Vec<&str> = common
        .iter()
        .map(|flag| field(flag, "name").as_str().expect("flag name"))
        .collect();
    assert_eq!(names, vec!["workspace", "config", "format"]);
    let formats = field(&common[2], "values")
        .as_array()
        .expect("format values")
        .iter()
        .map(|value| value.as_str().expect("format"))
        .collect::<Vec<_>>();
    assert_eq!(formats, vec!["text", "json"]);
    assert_eq!(string_array(&cli, "forbiddenFlags"), FORBIDDEN_FLAGS);
}

#[test]
fn exit_codes_and_inspector_classes_are_frozen_and_distinct() {
    let cli = contract();
    let codes = field(&cli, "exitCodes").as_array().expect("exit codes");
    let observed: Vec<i64> = codes
        .iter()
        .map(|entry| field(entry, "code").as_i64().expect("code"))
        .collect();
    assert_eq!(observed, vec![0, 1, 2, 3, 4]);
    let inspector = field(&cli, "inspectorClientExitCodes")
        .as_array()
        .expect("inspector codes");
    let classes: Vec<i64> = inspector
        .iter()
        .map(|entry| field(entry, "code").as_i64().expect("code"))
        .collect();
    assert_eq!(classes, vec![4, 5, 6, 10]);
    assert_eq!(
        cli.get("inspectorCodesAreNotProductCodes")
            .and_then(|value| value.as_bool()),
        Some(true)
    );
}

#[test]
fn per_command_flags_match_the_frozen_interface() {
    let cli = contract();
    let commands = field(&cli, "commands");
    let names = |command: &str| -> Vec<String> {
        field(field(commands, command), "flags")
            .as_array()
            .expect("flags array")
            .iter()
            .map(|flag| field(flag, "name").as_str().expect("flag name").to_owned())
            .collect()
    };
    assert_eq!(names("detect"), vec!["input", "stdin", "adapter"]);
    assert_eq!(names("ingest"), vec!["input", "stdin", "adapter"]);
    assert_eq!(names("inspect"), vec!["span"]);
    assert_eq!(names("validate"), vec!["input", "stdin"]);
    assert_eq!(names("brief"), vec!["budget", "llm-rerank"]);
    assert_eq!(names("repro"), vec!["output"]);
    assert_eq!(
        names("verify"),
        vec!["check-command", "fix-command", "repeats"]
    );
    assert_eq!(names("gate"), vec!["profile"]);
    assert_eq!(names("run"), vec!["check-command"]);
    assert_eq!(names("setup"), vec!["version"]);
    for read_only in ["mcp", "doctor"] {
        let entry = field(commands, read_only);
        assert_eq!(
            entry.get("flags").and_then(|v| v.as_array()).map(Vec::len),
            Some(0)
        );
    }
    let mcp = field(commands, "mcp");
    assert_eq!(
        string_array(mcp, "forbidden"),
        vec!["artifact", "path", "network"]
    );
    assert_eq!(
        field(commands, "doctor")
            .get("mutatingFlagsAllowed")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        string_array(field(commands, "setup"), "harnessValues"),
        vec!["claude-code", "codex", "gemini-cli", "opencode"]
    );
    assert_eq!(
        string_array(field(commands, "config"), "actions"),
        vec!["get <key>", "set <key> <value>", "validate"]
    );
    assert_eq!(
        string_array(field(commands, "config"), "allowedKeys"),
        vec![
            "brief_token_budget",
            "context_token_budget",
            "redaction",
            "llm_rerank"
        ]
    );
    let brief = field(commands, "brief");
    let flags = field(brief, "flags").as_array().expect("brief flags");
    assert_eq!(field(&flags[1], "balancedModeExitCode").as_u64(), Some(2));
    let verify = field(commands, "verify");
    let flags = field(verify, "flags").as_array().expect("verify flags");
    assert_eq!(field(&flags[2], "minimum").as_u64(), Some(1));
    assert_eq!(field(&flags[2], "maximum").as_u64(), Some(20));
    assert_eq!(field(&flags[2], "default").as_u64(), Some(3));
}

#[test]
fn compiled_binary_help_lists_every_command_without_forbidden_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_repro-anything"))
        .arg("--help")
        .output()
        .expect("run compiled CLI --help");
    assert!(
        output.status.success(),
        "fail-closed: CLI --help exited nonzero"
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 help output");
    for name in COMMANDS {
        assert!(
            stdout.contains(name),
            "fail-closed: --help omitted frozen command {name:?}"
        );
    }
    for flag in FORBIDDEN_FLAGS {
        assert!(
            !stdout.contains(flag),
            "fail-closed: --help advertises forbidden flag {flag:?}"
        );
    }
}

#[test]
fn compiled_binary_rejects_balanced_llm_rerank_with_exit_two() {
    let output = Command::new(env!("CARGO_BIN_EXE_repro-anything"))
        .args(["brief", "session-contract", "--llm-rerank"])
        .output()
        .expect("run compiled CLI brief --llm-rerank");
    assert_eq!(
        output.status.code(),
        Some(2),
        "fail-closed: balanced --llm-rerank must be a usage error (exit 2)"
    );
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        body.contains("BLOCKED") || body.contains("llm_rerank") || body.contains("usage"),
        "fail-closed: refusal must be a canonical, honest message"
    );
    for forbidden in ["success", "pass", "green", "verified", "likely"] {
        assert!(
            !body.contains(forbidden),
            "fail-closed: CLI emitted forbidden user-facing label {forbidden:?}"
        );
    }
}

#[test]
fn compiled_binary_uses_only_canonical_status_labels_in_json_mode() {
    let output = Command::new(env!("CARGO_BIN_EXE_repro-anything"))
        .args(["detect", "--format", "json", "--stdin"])
        .output()
        .expect("run compiled CLI detect --format json --stdin");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for forbidden in FORBIDDEN_FLAGS {
        assert!(!body.contains(forbidden));
    }
    let code = output.status.code().expect("exit code");
    assert!(
        matches!(code, 0..=4),
        "fail-closed: CLI emitted an exit code outside the frozen set"
    );
}
