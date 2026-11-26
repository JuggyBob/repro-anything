//! CLI surface proofs: frozen command set, forbidden flags, and exit-code contract.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn cli_bin() -> PathBuf {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"A:\ToolCache\target\repro-anything"));
    target.join("release").join(if cfg!(windows) {
        "repro-anything.exe"
    } else {
        "repro-anything"
    })
}

fn run(args: &[&str]) -> Output {
    Command::new(cli_bin())
        .args(args)
        .current_dir(repo_root())
        .stdin(Stdio::null())
        .output()
        .expect("release CLI must be runnable")
}

#[test]
fn help_lists_the_frozen_command_set() {
    let out = run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "detect", "ingest", "inspect", "validate", "brief", "repro", "verify", "gate", "run",
        "mcp", "setup", "doctor", "config",
    ] {
        assert!(text.contains(cmd), "help omits frozen command {cmd}");
    }
}

#[test]
fn forbidden_flags_are_absent() {
    let out = run(&["--help"]);
    let text = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--allow-shell",
        "--no-redact",
        "--include-pii",
        "--allow-local-db",
    ] {
        assert!(!text.contains(flag), "forbidden flag present: {flag}");
    }
}

#[test]
fn balanced_llm_rerank_is_usage_error_two() {
    let out = run(&[
        "--format",
        "json",
        "brief",
        "nonexistent-session",
        "--llm-rerank",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "balanced llm rerank must exit 2: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn run_rejects_shell_provenance() {
    let out = run(&[
        "--format",
        "json",
        "run",
        "nonexistent-session",
        "--",
        "sh",
        "-c",
        "echo injected",
    ]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.code() == Some(2),
        "shell argv must be refused with exit 2: {text}"
    );
}
