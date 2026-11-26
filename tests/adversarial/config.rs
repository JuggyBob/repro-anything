#![forbid(unsafe_code)]

//! Configuration is a closed four-key schema. No flag, environment value, or
//! TOML file may set an executable, shell, URL, redaction relaxation, path
//! escape, or a non-frozen budget.

use repro_anything::cli::config::{get, is_allowed_key, parse_toml, parse_value, set};
use repro_anything::cli::{Command, OutputFormat, Parsed};
use repro_anything::contracts::config::Config;
use repro_anything::digest::build_brief;
use repro_anything::security::{Workspace, assert_redaction_enabled};

use crate::common::{descriptor, event, workspace_root};

fn parsed() -> Parsed {
    Parsed {
        workspace: None,
        config: None,
        format: OutputFormat::Text,
        command: Command::Doctor,
    }
}

#[test]
fn executable_shell_url_and_escape_keys_are_refused() {
    for (key, value) in [
        ("executable_path", "/bin/sh"),
        ("shell", "bash"),
        ("url", "https://example.invalid"),
        ("path", "/etc/passwd"),
        ("workspace", "../outside"),
        ("approval_token", "forged"),
        ("command", "cargo test"),
        ("redaction", "false"),
        ("llm_rerank", "true"),
        ("context_token_budget", "4000"),
        ("brief_token_budget", "12345"),
        ("", ""),
    ] {
        assert!(parse_value(key, value).is_err(), "accepted {key}={value}");
    }
    for key in [
        "executable_path",
        "shell",
        "url",
        "path",
        "workspace",
        "approval_token",
        "command",
    ] {
        assert!(!is_allowed_key(key), "non-schema key allowed: {key}");
    }
    for key in [
        "brief_token_budget",
        "context_token_budget",
        "redaction",
        "llm_rerank",
    ] {
        assert!(is_allowed_key(key));
    }
    assert_eq!(
        parse_value("brief_token_budget", "8000").expect("allowed budget"),
        "8000"
    );
}

#[test]
fn hostile_toml_cannot_relax_or_escape() {
    assert!(parse_toml(b"executable = \"/bin/sh\"\nshell = \"bash\"\n").is_err());
    assert!(parse_toml(b"redaction = false\nllm_rerank = true\n").is_err());
    assert!(parse_toml(b"brief_token_budget = 4000\n../outside = 1\n").is_err());
    assert!(parse_toml(b"context_token_budget = 9999\n").is_err());
    assert!(parse_toml(b"url = \"https://evil.invalid\"\n").is_err());
    assert!(parse_toml(b"redaction = true\nllm_rerank = false\ninvalid = 1\n").is_err());

    let accepted = parse_toml(b"# comment\nbrief_token_budget = 1000\nredaction = true\n")
        .expect("schema-valid TOML");
    assert_eq!(
        accepted.get("brief_token_budget").map(String::as_str),
        Some("1000")
    );
    assert_eq!(accepted.get("redaction").map(String::as_str), Some("true"));
}

#[test]
fn config_set_and_get_refuse_forbidden_keys() {
    let root = workspace_root("config");
    let workspace = Workspace::open(&root).expect("open adversarial workspace");
    let parsed = parsed();
    for (key, value) in [
        ("executable_path", "/bin/sh"),
        ("shell", "cmd.exe"),
        ("url", "https://evil.invalid"),
        ("path", "/etc/passwd"),
        ("workspace", "../outside"),
        ("approval_token", "forged"),
    ] {
        assert!(set(&parsed, &workspace, key, value).is_err(), "set {key}");
        assert!(get(&parsed, &workspace, key).is_err(), "get {key}");
    }
    for (key, value, frozen) in [
        ("redaction", "false", "true"),
        ("llm_rerank", "true", "false"),
        ("context_token_budget", "9999", "8000"),
    ] {
        assert!(set(&parsed, &workspace, key, value).is_err(), "set {key}");
        assert_eq!(
            get(&parsed, &workspace, key).expect("canonical schema value"),
            frozen
        );
    }
    assert!(set(&parsed, &workspace, "brief_token_budget", "1000").is_ok());
    assert_eq!(
        get(&parsed, &workspace, "brief_token_budget").expect("allowed get"),
        "1000"
    );
}

#[test]
fn frozen_config_invariants_cannot_be_constructed() {
    assert!(Config::default().is_valid());
    assert!(
        !Config {
            redaction: false,
            ..Config::default()
        }
        .is_valid()
    );
    assert!(
        !Config {
            llm_rerank: true,
            ..Config::default()
        }
        .is_valid()
    );
    assert!(
        !Config {
            context_token_budget: 4000,
            ..Config::default()
        }
        .is_valid()
    );
    assert!(
        !Config {
            brief_token_budget: 999,
            ..Config::default()
        }
        .is_valid()
    );

    assert!(assert_redaction_enabled(true).is_ok());
    assert!(assert_redaction_enabled(false).is_err());

    let invalid = Config {
        redaction: false,
        ..Config::default()
    };
    assert!(
        build_brief(&descriptor(Vec::new()), &[event("failure")], &invalid).is_err(),
        "digest accepted relaxed redaction"
    );
}
