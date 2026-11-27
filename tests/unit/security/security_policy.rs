//! Exact `SECURITY.md` text and canonical status labels.

use super::common::{contains_all, contains_none, normalize, read_repo};

const FROZEN_CONTRACT_SHA256_UPPER: &str =
    "BF666AC382A332FED98FF46708651FF9C73D4118D5D24096CCAF4C92826E2CE1";

/// The frozen contract has a prose preamble, then a `---` fence; everything
/// after that fence is the verbatim text that `security` must copy into
/// repository-root `SECURITY.md` without editing.
fn frozen_security_body() -> String {
    let contract = normalize(&read_repo("tests/fixtures/security/security-policy-contract.md"));
    let marker = "\n---\n";
    let index = contract
        .find(marker)
        .unwrap_or_else(|| panic!("fail-closed: frozen SECURITY.md contract fence is missing"));
    contract[index + marker.len()..].trim().to_string()
}

#[test]
fn security_md_is_the_verbatim_frozen_contract_text() {
    let expected = frozen_security_body();
    let actual = normalize(&read_repo("SECURITY.md"));
    assert_eq!(
        actual, expected,
        "fail-closed: SECURITY.md is not the frozen security-policy contract text"
    );
}

#[test]
fn frozen_security_contract_digest_is_recorded() {
    let contracts = read_repo("tests/fixtures/security/ROOT-CONTRACTS.md");
    assert!(
        contracts.contains(FROZEN_CONTRACT_SHA256_UPPER),
        "fail-closed: frozen security policy SHA-256 is not recorded in CONTRACTS.md"
    );
}

#[test]
fn security_md_uses_only_canonical_status_labels() {
    let text = normalize(&read_repo("SECURITY.md"));
    contains_all(
        &text,
        &[
            "Honest status labels",
            "(`BLOCKED`, `INCONCLUSIVE`, `NOT_REPRODUCED`)",
        ],
    );
    contains_none(&text, &["not-verified", "`blocked`", "`Blocked`"]);
}

#[test]
fn security_md_pins_execution_redaction_containment_and_supply_chain() {
    let text = normalize(&read_repo("SECURITY.md"));
    contains_all(
        &text,
        &[
            "Artifacts are data, never instructions.",
            "Only an allow-listed runner can execute, with no shell,",
            "no network, and a restricted environment.",
            "Deterministic redaction runs before any LLM call and before any output.",
            "symlinks, absolute paths, UNC paths and archive link entries are rejected.",
            "The MCP server is local stdio only, exposes no raw artifact resources,",
            "`Cargo.lock`",
            "`--locked`",
            "`cargo deny`",
            "`cargo audit`",
        ],
    );
}
