#![forbid(unsafe_code)]

//! W2b CLI binary. The library surface owns parsing, containment, rendering,
//! and execution policy; this binary only injects the pinned runner catalogue
//! and writes the returned outcome to the correct stream.

use std::path::PathBuf;

use repro_anything::cli::{CliContext, run_with};
use repro_anything::contracts::config::Config;
use repro_anything::core::wiring::{Wiring, runner_catalogue, wired_runtime};
use repro_anything::harness::sha256_hex;

// Frozen packaging of the committed pinned runner-install manifest. The private
// file is intentionally not publishable, so the exact manifest text and its
// SHA-256 are frozen here; runtime still verifies the digest and every pinned
// runner binary before any catalogue is built, failing closed on mismatch.
const FROZEN_RUNNER_INSTALL_MANIFEST_SHA256: &str =
    "3980986f9a9aa620573e37d6d6f04376e1d43a279b90ded00f17eac5ed75687d";
// Exact-pinned CI runner-install manifest proposed by security under
// DECISION-090 (1077 bytes, LF only). Only this exact content or the frozen
// private manifest above is accepted; every other content fails closed.
const FROZEN_CI_RUNNER_INSTALL_MANIFEST_SHA256: &str =
    "dc412562ec33aa9b11e6492b2cc347efe84afc31f4a0b41b48573e786d6242fa";
const INSTALL_MANIFEST_PATH: &str = "security/runner-install-manifest.sha256";
const INSTALL_MANIFEST: &str = r#"# Pinned runner install manifest — contracts/runner-catalog.json (contract 1.1.0)
# Format: <sha256>  <absolute-path>  <runner-id>  <exact-version>
# Resolution is from this manifest only: exact absolute paths, never PATH-only.
# No shell, no interpreter, no artifact-derived program or path.
d9d1f16c0438e0e5e820b2bb40846e3cc6a023e0a835505c5c4b25664e46c3be  A:\Projects\Active\repro-anything\Internal\.rustup-home\toolchains\1.88.0-x86_64-pc-windows-msvc\bin\cargo.exe  cargo-test  cargo 1.88.0 (873a06493 2025-05-10)
a792a95ddd0c7211859983ae0803f58f5174b96fe478d35123684e98a82e7953  A:\Projects\Active\repro-anything\Internal\.dev-tool-home\bin\cargo-nextest.exe  cargo-nextest  cargo-nextest 0.9.114 (ff4ee9ac9 2025-11-19)
a792a95ddd0c7211859983ae0803f58f5174b96fe478d35123684e98a82e7953  A:\Projects\Active\repro-anything\Internal\.dev-tool-home\bin\cargo-nextest.exe  pinned-test-runner  cargo-nextest 0.9.114 (ff4ee9ac9 2025-11-19)
# The pinned-test-runner entry resolves to the pinned cargo-nextest 0.9.114
# executable; no separate test-runner binary is installed and no PATH lookup occurs.
"#;
// Exact CI runner-install literal from reports/w4/security/ci-runner-manifest-proposal.txt
// (1077 bytes, LF only, SHA-256 dc412562…). Its D:\a\... paths are absolute at use.
const INSTALL_MANIFEST_CI: &str = r#"# Pinned runner install manifest — contracts/runner-catalog.json (contract 1.1.0)
# Format: <sha256>  <absolute-path>  <runner-id>  <exact-version>
# Resolution is from this manifest only: exact absolute paths, never PATH-only.
# No shell, no interpreter, no artifact-derived program or path.
d9d1f16c0438e0e5e820b2bb40846e3cc6a023e0a835505c5c4b25664e46c3be  D:\a\repro-anything\repro-anything\.rustup-home\toolchains\1.88.0-x86_64-pc-windows-msvc\bin\cargo.exe  cargo-test  cargo 1.88.0 (873a06493 2025-05-10)
a792a95ddd0c7211859983ae0803f58f5174b96fe478d35123684e98a82e7953  D:\a\repro-anything\repro-anything\.dev-tool-home\bin\cargo-nextest.exe  cargo-nextest  cargo-nextest 0.9.114 (ff4ee9ac9 2025-11-19)
a792a95ddd0c7211859983ae0803f58f5174b96fe478d35123684e98a82e7953  D:\a\repro-anything\repro-anything\.dev-tool-home\bin\cargo-nextest.exe  pinned-test-runner  cargo-nextest 0.9.114 (ff4ee9ac9 2025-11-19)
# The pinned-test-runner entry resolves to the pinned cargo-nextest 0.9.114
# executable; no separate test-runner binary is installed and no PATH lookup occurs.
"#;

/// Resolve the pinned manifest at the fixed path, accept ONLY one of the two
/// exact frozen digests, and select the byte-exact embedded literal that
/// corresponds to that digest as the source of runner paths/ids/versions.
/// Any other content fails closed before a runner is resolved or executed.
fn accepted_install_manifest() -> Option<&'static str> {
    if let Ok(text) = std::fs::read_to_string(INSTALL_MANIFEST_PATH) {
        let digest = sha256_hex(text.as_bytes());
        if digest.eq_ignore_ascii_case(FROZEN_RUNNER_INSTALL_MANIFEST_SHA256) {
            return Some(INSTALL_MANIFEST);
        }
        if digest.eq_ignore_ascii_case(FROZEN_CI_RUNNER_INSTALL_MANIFEST_SHA256) {
            return Some(INSTALL_MANIFEST_CI);
        }
        return None;
    }
    let digest = sha256_hex(INSTALL_MANIFEST.as_bytes());
    if digest.eq_ignore_ascii_case(FROZEN_RUNNER_INSTALL_MANIFEST_SHA256) {
        return Some(INSTALL_MANIFEST);
    }
    if digest.eq_ignore_ascii_case(FROZEN_CI_RUNNER_INSTALL_MANIFEST_SHA256) {
        return Some(INSTALL_MANIFEST_CI);
    }
    None
}

fn pinned_context() -> Option<CliContext> {
    let manifest = accepted_install_manifest()?;
    let mut cargo_test: Option<PathBuf> = None;
    let mut cargo_nextest: Option<PathBuf> = None;
    let mut pinned_test_runner: Option<PathBuf> = None;

    for line in manifest.lines() {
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
