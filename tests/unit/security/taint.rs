//! Injection signals are required and non-empty signals fail closed: taint,
//! BLOCKED verdict, `needs_human_input`, and no approval token.

use super::common::{contains_all, contains_none, read_repo};

const REQUIRED_TAINT_TOKENS: &[&str] = &[
    "\"injectionSignalsRequired\": true",
    "\"scanOrder\": \"before redaction, counting, fingerprinting, digesting, and repro generation\"",
    "\"hiddenCharactersReported\": true",
    "\"verdict\": \"BLOCKED\"",
    "\"briefStatus\": \"needs_human_input\"",
    "\"taint_blocked\": true",
    "\"requires_fresh_session\": true",
    "\"approvalToken\": null",
    "\"taintIsAuthorizationBoundary\": false",
    "\"sessionResetClearsTaint\": true",
    "\"postResetExecutionUnchanged\": true",
    "\"approvalTokenMintedOrAccepted\": false",
    "\"artifactProvenanceRejected\": true",
    "\"closed-runner-catalogue\"",
    "\"absolute-runner-path\"",
    "\"argv-schema\"",
    "\"env-clear-and-allow-list\"",
    "\"path-containment\"",
    "\"timeout-and-spawn-caps\"",
];

const FORBIDDEN_TAINT_TOKENS: &[&str] = &[
    "\"injectionSignalsRequired\": false",
    "\"hiddenCharactersReported\": false",
    "\"taintIsAuthorizationBoundary\": true",
    "\"sessionResetClearsTaint\": false",
    "\"postResetExecutionUnchanged\": false",
    "\"approvalTokenMintedOrAccepted\": true",
    "\"artifactProvenanceRejected\": false",
    "\"approvalToken\": \"",
];

#[test]
fn injection_signals_required_and_non_empty_signals_block() {
    let contract = read_repo("contracts/taint-contract.json");
    contains_all(&contract, REQUIRED_TAINT_TOKENS);
    contains_none(&contract, FORBIDDEN_TAINT_TOKENS);
}

#[test]
fn scan_precedes_redaction_counting_fingerprint_and_repro() {
    let contract = read_repo("contracts/taint-contract.json");
    assert!(
        contract.contains(
            "\"scanOrder\": \"before redaction, counting, fingerprinting, digesting, and repro generation\""
        ),
        "fail-closed: injection scan order is not pinned before redaction and hashing"
    );
    let policy = read_repo("tests/fixtures/security/security-policy-contract.md");
    contains_all(
        &policy,
        &["Deterministic redaction runs before any LLM call and before any output."],
    );
}

#[test]
fn reset_clears_taint_but_never_relaxes_execution() {
    let contract = read_repo("contracts/taint-contract.json");
    contains_all(
        &contract,
        &[
            "\"sessionResetClearsTaint\": true",
            "\"postResetExecutionUnchanged\": true",
            "\"taintIsAuthorizationBoundary\": false",
            "\"approvalTokenMintedOrAccepted\": false",
        ],
    );
}

#[test]
fn fixture_manifest_pins_injection_policy() {
    let manifest = read_repo("tests/fixtures/manifest.json");
    contains_all(
        &manifest,
        &[
            "\"artifactsAreData\": true",
            "\"scanBeforeRedaction\": true",
            "\"nonEmptySignalsBlock\": true",
            "\"approvalToken\": null",
        ],
    );
}

#[test]
fn mcp_state_can_never_carry_an_approval_token() {
    let tools = read_repo("contracts/mcp-tools.json");
    let approval_token_null =
        super::common::count(&tools, "\"approvalToken\": {\"type\": \"null\"}");
    assert_eq!(
        approval_token_null, 2,
        "fail-closed: MCP tool schemas must pin approvalToken to null in both state views"
    );
    assert_eq!(
        super::common::count(&tools, "\"approvalToken\""),
        4,
        "fail-closed: unexpected approvalToken schema surface"
    );
    assert!(
        !tools.contains("\"approvalToken\": {\"type\": \"string\"}"),
        "fail-closed: an MCP state schema permits a string approval token"
    );
}
