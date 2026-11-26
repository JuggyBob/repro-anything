//! Release-boundary manifest behaviour, verified without touching the real Release tree.
//! The gate script computes ROOT as the parent of its own directory and RELEASE as
//! ROOT/../Release, so a disposable sandbox reproduces the missing/empty cases exactly.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn bash_program() -> &'static str {
    if cfg!(windows) {
        r"C:\Program Files\Git\bin\bash.exe"
    } else {
        "bash"
    }
}

fn sandbox(tag: &str) -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix(&format!("repro-rb-{tag}-"))
        .tempdir()
        .expect("disposable sandbox must be creatable");
    fs::create_dir_all(dir.path().join("repo/scripts")).expect("sandbox scripts dir");
    fs::copy(
        repo_root().join("scripts/verify-release-boundary.sh"),
        dir.path().join("repo/scripts/verify-release-boundary.sh"),
    )
    .expect("gate script must be copied verbatim");
    dir
}

fn run_gate(root: &Path) -> (i32, String, String) {
    let out = Command::new(bash_program())
        .arg(root.join("repo/scripts/verify-release-boundary.sh"))
        .output()
        .expect("bash must execute the release-boundary gate");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn missing_release_exits_two() {
    let dir = sandbox("missing");
    let (code, stdout, stderr) = run_gate(dir.path());
    assert_ne!(code, 0, "missing Release must never exit 0: {stdout}");
    assert_eq!(code, 2, "missing Release must exit 2 (BLOCKED): {stderr}");
    assert!(
        stderr.contains("Release directory is missing"),
        "gate must name the missing-directory refusal: {stderr}"
    );
}

#[test]
fn empty_release_exits_two() {
    let dir = sandbox("empty");
    let release = dir.path().join("Release");
    fs::create_dir_all(&release).expect("sandbox Release dir");
    let init = Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&release)
        .status()
        .expect("git init must run");
    assert!(init.success(), "git init in sandbox must succeed");
    let (code, stdout, stderr) = run_gate(dir.path());
    assert_ne!(code, 0, "empty Release must never exit 0: {stdout}");
    assert_eq!(code, 2, "empty Release must exit 2 (BLOCKED): {stderr}");
    assert!(
        stderr.contains("Release has no tracked files"),
        "gate must name the empty-tree refusal: {stderr}"
    );
}

#[test]
fn script_carries_private_path_and_content_guards() {
    let src = fs::read_to_string(repo_root().join("scripts/verify-release-boundary.sh"))
        .expect("gate script must be readable");
    for token in [
        "status --porcelain",
        r"docs\/contracts",
        r"contracts\/holdouts",
        "handoff",
        "BEGIN .*PRIVATE KEY",
        "gitleaks detect --no-git",
        "security/gitleaks.toml",
    ] {
        assert!(src.contains(token), "gate script missing guard: {token}");
    }
    assert!(
        !src.contains("continue-on-error"),
        "gate must not weaken checks"
    );
}
