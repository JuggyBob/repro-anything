//! Closed runner catalogue, absolute program, cleared environment, no shell,
//! rejected artifact provenance, and capped output/timeout/spawns.

use super::common::{contains_all, contains_none, count, read_repo};

#[test]
fn runner_catalogue_is_closed_and_absolute() {
    let tools = read_repo("contracts/mcp-tools.json");
    contains_all(
        &tools,
        &[
            "\"enum\": [\"cargo-test\", \"cargo-nextest\", \"pinned-test-runner\"]",
            "\"runnerAbsolutePath\"",
            "\"argv\": {\"type\": \"array\", \"minItems\": 1, \"items\": {\"type\": \"string\"}}",
        ],
    );
    contains_none(
        &tools,
        &[
            "\"enum\": [\"cargo-test\", \"cargo-nextest\", \"pinned-test-runner\", \"sh\"]",
            "\"runner\": {\"enum\": [\"sh\"]}",
        ],
    );
}

#[test]
fn command_provenance_is_only_template_or_caller() {
    let tools = read_repo("contracts/mcp-tools.json");
    contains_all(&tools, &["\"enum\": [\"template\", \"caller\"]"]);
    contains_none(
        &tools,
        &[
            "\"enum\": [\"template\", \"caller\", \"artifact\"]",
            "\"commandProvenance\": {\"const\": \"artifact\"}",
            "\"enum\": [\"artifact\", \"template\", \"caller\"]",
        ],
    );
    let cli = read_repo("contracts/cli-contract.json");
    contains_all(
        &cli,
        &["\"trailingArgv\": \"caller argv through closed catalogue\""],
    );
}

#[test]
fn environment_is_cleared_and_the_allow_list_is_pinned() {
    let taint = read_repo("contracts/taint-contract.json");
    contains_all(
        &taint,
        &[
            "\"env-clear-and-allow-list\"",
            "\"argv-schema\"",
            "\"timeout-and-spawn-caps\"",
        ],
    );
    let policy = read_repo("tests/fixtures/security/security-policy-contract.md");
    contains_all(
        &policy,
        &[
            "Only an allow-listed runner can execute, with no shell,",
            "no network, and a restricted environment.",
            "Commands are recorded with",
        ],
    );
    let tools = read_repo("contracts/mcp-tools.json");
    contains_all(&tools, &["\"environmentKeys\"", "\"runnerAbsolutePath\""]);
}

#[test]
fn output_timeout_and_spawn_caps_are_frozen() {
    let tools = read_repo("contracts/mcp-tools.json");
    contains_all(
        &tools,
        &[
            "\"timeoutSeconds\": {\"const\": 120}",
            "\"spawnIndex\": {\"type\": \"integer\", \"minimum\": 1, \"maximum\": 20}",
            "\"emittedStdout\": {\"type\": \"string\", \"maxLength\": 8192}",
            "\"emittedStderr\": {\"type\": \"string\", \"maxLength\": 8192}",
        ],
    );
    assert_eq!(
        count(&tools, "\"timeoutSeconds\": {\"const\": 120}"),
        2,
        "fail-closed: runner timeout must be 120 s on every execution result"
    );
    let budgets = read_repo("contracts/budgets.json");
    contains_all(
        &budgets,
        &[
            "\"capturedBytes\": 1048576",
            "\"emittedBytes\": 8192",
            "\"runnerSeconds\": 120",
            "\"hardTotalSeconds\": 600",
            "\"maxSpawns\": 20",
        ],
    );
}

#[test]
fn no_shell_or_network_configuration_can_be_requested() {
    let config = read_repo("contracts/config-schema.json");
    contains_all(
        &config,
        &[
            "\"forbiddenConfiguration\": [\"executable path\", \"shell\", \"URL\", \"redaction relaxation\", \"path escape\"]",
            "\"redaction\": {\"type\": \"boolean\", \"const\": true, \"default\": true}",
        ],
    );
    let cli = read_repo("contracts/cli-contract.json");
    contains_all(
        &cli,
        &[
            "\"forbidden\": [\"artifact\", \"path\", \"network\"]",
            "\"forbiddenFlags\": [\"--allow-shell\", \"--no-redact\", \"--include-pii\", \"--allow-local-db\"]",
        ],
    );
}

#[test]
fn taint_gate_applies_to_every_execution_check() {
    let tools = read_repo("contracts/mcp-tools.json");
    // run_check and verify_repro both describe the same allow-listed path.
    assert!(
        tools.contains("the same allow-listed executor as CLI run"),
        "fail-closed: MCP run_check must share the CLI run executor"
    );
    let taint = read_repo("contracts/taint-contract.json");
    contains_all(
        &taint,
        &[
            "\"artifactProvenanceRejected\": true",
            "\"taintIsAuthorizationBoundary\": false",
        ],
    );
}
