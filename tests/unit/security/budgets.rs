//! Frozen budget constants from `contracts/budgets.json` (§3.6 of the master
//! prompt). A drift in any value fails closed.

use super::common::read_repo;

const FROZEN_BUDGETS: &[(&str, &str)] = &[
    ("contractVersion", "\"contractVersion\": \"1.0.0\""),
    ("units", "\"units\": \"bytes unless noted\""),
    ("artifactBytes", "\"artifactBytes\": 26214400"),
    (
        "zipDecompressedBytes",
        "\"zipDecompressedBytes\": 104857600",
    ),
    ("zipEntryBytes", "\"zipEntryBytes\": 8388608"),
    ("zipEntries", "\"zipEntries\": 500"),
    ("lineBytes", "\"lineBytes\": 16384"),
    (
        "briefTokenBudgets",
        "\"briefTokenBudgets\": [1000, 4000, 8000]",
    ),
    (
        "defaultBriefTokenBudget",
        "\"defaultBriefTokenBudget\": 4000",
    ),
    ("contextTokens", "\"contextTokens\": 8000"),
    ("capturedBytes", "\"capturedBytes\": 1048576"),
    ("emittedBytes", "\"emittedBytes\": 8192"),
    ("runnerSeconds", "\"runnerSeconds\": 120"),
    ("hardTotalSeconds", "\"hardTotalSeconds\": 600"),
    ("maxSpawns", "\"maxSpawns\": 20"),
    ("workspaceModeOctal", "\"workspaceModeOctal\": \"0700\""),
    ("proofRepeatsPerSide", "\"proofRepeatsPerSide\": 3"),
    (
        "onLimit",
        "\"onLimit\": {\"truncated\": true, \"warning\": \"ParseWarning\"}",
    ),
];

#[test]
fn frozen_budget_constants_are_exact() {
    let json = read_repo("contracts/budgets.json");
    for (name, needle) in FROZEN_BUDGETS {
        assert!(
            json.contains(needle),
            "fail-closed: frozen budget {name} has drifted"
        );
    }
}

#[test]
fn only_three_brief_budgets_are_admitted() {
    let budgets = read_repo("contracts/budgets.json");
    let config = read_repo("contracts/config-schema.json");
    let cli = read_repo("contracts/cli-contract.json");
    let exact = "\"briefTokenBudgets\": [1000, 4000, 8000]";
    assert!(
        budgets.contains(exact),
        "fail-closed: brief budget set is not exactly 1000/4000/8000"
    );
    assert!(
        config.contains("\"enum\": [1000, 4000, 8000], \"default\": 4000"),
        "fail-closed: configuration admits a budget outside the frozen set"
    );
    assert!(
        cli.contains("\"values\": [1000, 4000, 8000], \"default\": 4000"),
        "fail-closed: CLI admits a budget outside the frozen set"
    );
}

#[test]
fn captured_and_emitted_caps_match_execution_envelope() {
    let budgets = read_repo("contracts/budgets.json");
    let tools = read_repo("contracts/mcp-tools.json");
    assert!(budgets.contains("\"capturedBytes\": 1048576"));
    assert!(budgets.contains("\"emittedBytes\": 8192"));
    assert!(tools.contains("\"emittedStdout\": {\"type\": \"string\", \"maxLength\": 8192}"));
    assert!(tools.contains("\"emittedStderr\": {\"type\": \"string\", \"maxLength\": 8192}"));
}
