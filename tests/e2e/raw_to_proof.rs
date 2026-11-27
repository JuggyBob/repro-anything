//! Raw artifact -> brief -> repro -> proof, end to end through shipped binaries.
//! Publishable fixtures cover all four MVPMUST adapters. Every assertion is on
//! contract-visible output; no implementation source is read or modified.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

// Serialize CLI invocations: tests run in parallel and the CLI uses one
// deterministic session workspace, so overlapping calls can collide.
static CLI_LOCK: Mutex<()> = Mutex::new(());

const ADAPTERS: [(&str, &str); 4] = [
    (
        "text-stack",
        "tests/fixtures/text-stack/assertion-failure.txt",
    ),
    (
        "github-actions-zip",
        "tests/fixtures/github-actions-zip/actions-assertion.zip",
    ),
    (
        "sentry-event-json",
        "tests/fixtures/sentry-event-json/nested-error.json",
    ),
    (
        "agent-session-jsonl",
        "tests/fixtures/agent-session-jsonl/pairing.jsonl",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"A:\ToolCache\target\repro-anything"))
}

fn cli_bin() -> PathBuf {
    target_dir().join("release").join(if cfg!(windows) {
        "repro-anything.exe"
    } else {
        "repro-anything"
    })
}

fn run_cli(args: &[&str]) -> Output {
    let _guard = CLI_LOCK.lock().expect("CLI lock poisoned");
    Command::new(cli_bin())
        .args(args)
        .current_dir(repo_root())
        .stdin(Stdio::null())
        .output()
        .expect("release CLI must be runnable")
}

fn field<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    v.get(key)
        .or_else(|| v.get("details").and_then(|d| d.get(key)))
}

fn parse_canonical(out: &Output, expected_exit: i32) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(expected_exit),
        "exit mismatch: stdout={stdout} stderr={stderr}"
    );
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("canonical CLI output must be JSON");
    assert!(value.is_object(), "canonical CLI output must be an object");
    for forbidden in ["success", "pass", "ok", "green", "likely"] {
        assert!(
            !stdout.contains(&format!("\"{forbidden}\"")),
            "forbidden status label {forbidden} in {stdout}"
        );
    }
    value
}

fn verdict_value(v: &serde_json::Value) -> String {
    field(v, "verdict")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

#[test]
fn all_four_adapters_detect_and_ingest_without_human_input() {
    for (adapter, rel) in ADAPTERS {
        let path = repo_root().join(rel);
        assert!(path.is_file(), "publishable fixture missing: {rel}");

        let detect = parse_canonical(&run_cli(&["--format", "json", "detect", "--input", rel]), 0);
        assert_eq!(
            field(&detect, "command").and_then(|x| x.as_str()),
            Some("detect")
        );
        assert_eq!(
            field(&detect, "adapter").and_then(|x| x.as_str()),
            Some(adapter),
            "adapter sniff mismatch for {rel}: {detect}"
        );
        assert!(
            field(&detect, "supported").and_then(|x| x.as_bool()) == Some(true),
            "primary fixture must be supported: {detect}"
        );
        assert!(
            field(&detect, "confidence")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0)
                >= 0.6,
            "confidence below 0.6 must be ingested_unparsed: {detect}"
        );

        let ingest = parse_canonical(&run_cli(&["--format", "json", "ingest", "--input", rel]), 0);
        let session = field(&ingest, "sessionId")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        assert!(
            !session.is_empty(),
            "ingest must create a session: {ingest}"
        );
    }
}

#[test]
fn cli_raw_artifact_to_brief_to_repro_to_proof() {
    let ingest = parse_canonical(
        &run_cli(&["--format", "json", "ingest", "--input", ADAPTERS[0].1]),
        0,
    );
    let session = field(&ingest, "sessionId")
        .and_then(|x| x.as_str())
        .expect("ingest must return sessionId")
        .to_string();

    let brief = parse_canonical(
        &run_cli(&["--format", "json", "brief", &session, "--budget", "4000"]),
        0,
    );
    // Top-level `status` is the canonical verdict; the frozen brief state lives
    // in `details.brief_status` (CONTRACTS.md §2).
    let brief_status = brief
        .get("details")
        .and_then(|details| details.get("brief_status"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    assert!(
        ["complete", "partial", "insufficient", "needs_human_input"].contains(&brief_status),
        "brief status outside vocabulary: {brief}"
    );

    let repro = parse_canonical(&run_cli(&["--format", "json", "repro", &session]), 0);
    let check = field(&repro, "checkCommand").expect("ReproSpec needs checkCommand");
    let argv: &[serde_json::Value] = check
        .get("argv")
        .and_then(|x| x.as_array())
        .map_or(&[], |v| v.as_slice());
    assert!(
        !argv.is_empty(),
        "checkCommand argv must be non-empty: {repro}"
    );
    assert_eq!(
        check.get("commandProvenance").and_then(|x| x.as_str()),
        Some("template"),
        "artifact provenance is rejected: {repro}"
    );

    let proof = parse_canonical(
        &run_cli(&["--format", "json", "verify", &session, "--repeats", "3"]),
        0,
    );
    let red = proof
        .get("redRuns")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let green = proof
        .get("greenRuns")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    assert_eq!(red.len(), 3, "proof needs exactly 3 red runs: {proof}");
    assert_eq!(green.len(), 3, "proof needs exactly 3 green runs: {proof}");
    assert!(
        field(&proof, "conditionsSha256")
            .and_then(|x| x.as_str())
            .is_some_and(|s| s.len() == 64),
        "proof needs a conditions hash"
    );
    let verdict = verdict_value(&proof);
    assert!(
        ["REPRODUCED", "FIX_PROVEN", "INCONCLUSIVE"].contains(&verdict.as_str()),
        "proof verdict outside accepted outcomes: {proof}"
    );
    for run in red.iter().chain(green.iter()) {
        let runner = run
            .get("runnerAbsolutePath")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        assert!(
            PathBuf::from(runner).is_absolute(),
            "runner must be absolute: {run}"
        );
        assert_eq!(
            run.get("timeoutSeconds").and_then(|x| x.as_i64()),
            Some(120)
        );
        let spawn = run.get("spawnIndex").and_then(|x| x.as_i64()).unwrap_or(0);
        assert!((1..=20).contains(&spawn), "spawnIndex out of bounds: {run}");
        assert!(
            run.get("environmentKeys")
                .and_then(|x| x.as_array())
                .is_some(),
            "execution evidence must record environment key names only: {run}"
        );
        assert!(
            run.get("capturedSha256")
                .and_then(|x| x.as_str())
                .is_some_and(|s| s.len() == 64),
            "captured output must be hashed: {run}"
        );
    }
}

#[test]
fn unsupported_artifact_kind_returns_exit_four() {
    let rel = "reports/w3/e2e-verifier/opaque-unsupported.bin";
    let opaque_path = repo_root().join(rel);
    std::fs::create_dir_all(
        opaque_path
            .parent()
            .expect("opaque fixture path has a parent directory"),
    )
    .expect("create owned report dir for opaque fixture");
    std::fs::write(opaque_path, [0u8, 1, 2, 0xff, 0x80, 7])
        .expect("write opaque fixture in owned report dir");
    let out = run_cli(&["--format", "json", "detect", "--input", rel]);
    let v = parse_canonical(&out, 4);
    let status = field(&v, "status").and_then(|x| x.as_str()).unwrap_or("");
    assert_eq!(
        status, "UNSUPPORTED",
        "unknown kind must be UNSUPPORTED: {v}"
    );
}

#[test]
fn outcome_hashes_are_distinct() {
    let mut hashes = Vec::new();
    for (_, rel) in ADAPTERS {
        let v = parse_canonical(&run_cli(&["--format", "json", "ingest", "--input", rel]), 0);
        let session = field(&v, "sessionId")
            .and_then(|x| x.as_str())
            .expect("ingest must return sessionId");
        let p = parse_canonical(
            &run_cli(&["--format", "json", "verify", session, "--repeats", "3"]),
            0,
        );
        let h = field(&p, "conditionsSha256")
            .and_then(|x| x.as_str())
            .expect("proof must carry conditionsSha256");
        hashes.push(h.to_string());
    }
    assert_eq!(
        hashes.len(),
        4,
        "one proof hash per MVPMUST adapter: {hashes:?}"
    );
    for (i, a) in hashes.iter().enumerate() {
        for b in hashes.iter().skip(i + 1) {
            assert_ne!(a, b, "distinct outcomes must have distinct evidence hashes");
        }
    }
}
