//! MCP stdio proofs: stdout purity, both protocol eras, frozen 16-tool surface.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stdio_bin() -> PathBuf {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"A:\ToolCache\target\repro-anything"));
    target
        .join("release")
        .join(if cfg!(windows) { "stdio.exe" } else { "stdio" })
}

const EXPECTED_TOOLS: [&str; 16] = [
    "detect_artifact",
    "ingest_artifact",
    "inspect_artifact",
    "validate_artifact",
    "create_brief",
    "create_repro",
    "verify_repro",
    "gate_session",
    "run_check",
    "get_session",
    "list_sessions",
    "session_status",
    "get_span",
    "export_issue",
    "setup_harness",
    "doctor",
];

const IDEMPOTENT: [&str; 5] = [
    "get_session",
    "list_sessions",
    "session_status",
    "get_span",
    "export_issue",
];
const DESTRUCTIVE: [&str; 3] = ["verify_repro", "gate_session", "run_check"];

fn exchange(requests: &[Value]) -> (Vec<String>, String) {
    let mut child = Command::new(stdio_bin())
        .current_dir(repo_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("stdio MCP binary must be runnable");
    {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        for request in requests {
            writeln!(stdin, "{request}").expect("write JSON-RPC request");
        }
    }
    let out = child.wait_with_output().expect("wait for MCP server");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (stdout.lines().map(str::to_string).collect(), stderr)
}

fn pure_messages(lines: &[String]) -> Vec<Value> {
    let mut messages = Vec::new();
    for line in lines {
        if line.is_empty() {
            panic!("blank stdout line violates NDJSON purity");
        }
        assert!(
            line.starts_with("{\"jsonrpc\":\"2.0\","),
            "non-compact JSON-RPC line: {line}"
        );
        assert!(!line.starts_with('\u{feff}'), "BOM on stdout: {line}");
        assert!(!line.contains('\u{1b}'), "ANSI on stdout: {line}");
        let value: Value = serde_json::from_str(line).expect("stdout line must parse as JSON");
        let obj = value.as_object().expect("stdout message must be an object");
        assert_eq!(obj.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        let kinds = ["method", "result", "error"]
            .iter()
            .filter(|k| obj.contains_key(**k))
            .count();
        assert_eq!(kinds, 1, "exactly one of method/result/error: {line}");
        messages.push(value);
    }
    messages
}

fn legacy_init() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "e2e-verifier", "version": "0.1.0"}
        }
    })
}

#[test]
fn legacy_stdout_is_pure_and_lists_sixteen_tools() {
    let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    let (lines, stderr) = exchange(&[legacy_init(), initialized, list]);
    assert!(
        stderr.contains("MCP server ready"),
        "readiness must be on stderr: {stderr}"
    );
    let messages = pure_messages(&lines);
    let listing = messages
        .iter()
        .find(|m| m.get("id").and_then(Value::as_i64) == Some(2))
        .expect("tools/list result");
    let tools = listing
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("tools array");
    assert_eq!(tools.len(), 16, "frozen tool count");
    let mut names: Vec<&str> = tools
        .iter()
        .map(|t| t.get("name").and_then(Value::as_str).unwrap_or(""))
        .collect();
    names.sort_unstable();
    let mut expected = EXPECTED_TOOLS;
    expected.sort_unstable();
    assert_eq!(names, expected, "frozen tool roster mismatch");
}

#[test]
fn annotations_and_result_envelope_are_frozen() {
    let (lines, _) = exchange(&[
        legacy_init(),
        json!({
            "jsonrpc": "2.0", "method": "notifications/initialized"
        }),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]);
    let messages = pure_messages(&lines);
    let tools = messages
        .iter()
        .find(|m| m.get("id").and_then(Value::as_i64) == Some(2))
        .and_then(|m| m.get("result"))
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("tools array");
    for tool in tools {
        let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
        let ann = tool.get("annotations").expect("tool annotations");
        assert_eq!(
            ann.get("openWorldHint").and_then(Value::as_bool),
            Some(false)
        );
        let idempotent = ann
            .get("idempotentHint")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(
            idempotent,
            IDEMPOTENT.contains(&name),
            "idempotentHint policy violated by {name}"
        );
        let destructive = ann
            .get("destructiveHint")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(
            destructive,
            DESTRUCTIVE.contains(&name),
            "destructiveHint policy violated by {name}"
        );
        assert!(
            tool.get("inputSchema").is_some(),
            "{name} needs input schema"
        );
        assert!(
            tool.get("outputSchema").is_some(),
            "{name} needs output schema"
        );
    }
}

#[test]
fn modern_era_discover_advertises_both_protocols() {
    let discover = json!({
        "jsonrpc": "2.0", "id": 1, "method": "server/discover",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        }}
    });
    let (lines, stderr) = exchange(&[discover]);
    assert!(stderr.contains("MCP server ready"));
    let messages = pure_messages(&lines);
    let result = messages
        .iter()
        .find(|m| m.get("id").and_then(Value::as_i64) == Some(1))
        .and_then(|m| m.get("result"))
        .expect("server/discover result");
    assert_eq!(
        result.get("resultType").and_then(Value::as_str),
        Some("complete")
    );
    let versions = result
        .get("supportedVersions")
        .and_then(Value::as_array)
        .expect("supportedVersions");
    assert!(versions.iter().any(|v| v.as_str() == Some("2026-07-28")));
    assert!(versions.iter().any(|v| v.as_str() == Some("2025-11-25")));
}
