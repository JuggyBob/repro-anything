#![forbid(unsafe_code)]

//! W2b CLI binary. The library surface owns parsing, containment, rendering,
//! and execution policy; this binary only injects the pinned runner catalogue
//! and writes the returned outcome to the correct stream.

use std::path::PathBuf;

use repro_anything::cli::{CliContext, run_with};
use repro_anything::contracts::config::Config;
use repro_anything::core::wiring::{Wiring, runner_catalogue, wired_runtime};
use repro_anything::harness::sha256_hex;

const INSTALL_MANIFEST: &str = include_str!("../../security/runner-install-manifest.sha256");

fn pinned_context() -> Option<CliContext> {
    let mut cargo_test: Option<PathBuf> = None;
    let mut cargo_nextest: Option<PathBuf> = None;
    let mut pinned_test_runner: Option<PathBuf> = None;

    for line in INSTALL_MANIFEST.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Format: <sha256>  <absolute-path>  <runner-id>  <exact-version...>
        // The exact-version field contains spaces, so only the first three
        // tokens are structural; the remainder is opaque version text.
        if fields.len() < 4 {
            return None;
        }
        let (expected, path, runner_id) = (fields[0], fields[1], fields[2]);
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        if !sha256_hex(&bytes).eq_ignore_ascii_case(expected) {
            return None;
        }
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return None;
        }
        let slot = match runner_id {
            "cargo-test" => &mut cargo_test,
            "cargo-nextest" => &mut cargo_nextest,
            "pinned-test-runner" => &mut pinned_test_runner,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(path);
    }

    let catalogue = runner_catalogue(cargo_test?, cargo_nextest?, pinned_test_runner?).ok()?;
    let workdir = std::env::current_dir().ok()?;
    // Capability-root the workspace once at the trusted Internal root; the
    // WorkspaceStateStore writes contained .repro/sessions/<id>/state.json.
    let workspace = repro_anything::security::Workspace::open(&workdir).ok()?;
    let wiring = Wiring::with_runners_and_workspace(catalogue, workdir.clone(), workdir, workspace);
    let context = match wired_runtime(Config::default(), &wiring) {
        Ok((pipeline, context)) => context.with_artifact_pipeline(pipeline),
        Err(_) => wiring.cli_context(),
    };
    Some(context)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let context = pinned_context().unwrap_or_default();
    let outcome = run_with(argv, &context);
    if outcome.exit_code == 2 {
        eprintln!("{}", outcome.body);
    } else {
        println!("{}", outcome.body);
    }
    std::process::exit(outcome.exit_code);
}
