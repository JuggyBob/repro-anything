//! Fail-closed path containment, as pinned by the frozen contracts.
//!
//! Required rejection classes (master prompt §3.6): absolute paths, `..`,
//! UNC / `\\?\`, drive letters, device names, trailing dot/space, NTFS ADS,
//! symlinks (`symlink_metadata`/`read_link`), archive link entries, and any
//! canonicalized path outside the 0700 workspace root. Per-class API-level
//! probes require the stable `security` public API and are recorded as an
//! open request; these checks fail closed on the frozen contract artifacts.

use super::common::contains_all;

#[test]
fn workspace_paths_are_confined_by_the_frozen_tool_schema() {
    let tools = super::common::read_repo("contracts/mcp-tools.json");
    contains_all(&tools, &["\"^(?!/", "//).+\""]);
}

#[test]
fn policy_pins_symlink_absolute_unc_and_archive_link_rejection() {
    let policy = super::common::read_repo("tests/fixtures/security/security-policy-contract.md");
    contains_all(
        &policy,
        &[
            "Paths are canonicalized and confined to a private temporary workspace;",
            "symlinks, absolute paths, UNC paths and archive link entries are rejected.",
        ],
    );
}

#[test]
fn taint_contract_requires_path_containment_on_every_execution() {
    let contract = super::common::read_repo("contracts/taint-contract.json");
    contains_all(
        &contract,
        &["\"path-containment\"", "\"absolute-runner-path\""],
    );
}

#[test]
fn fixtures_pin_link_and_unsafe_path_rejection() {
    let manifest = super::common::read_repo("tests/fixtures/manifest.json");
    contains_all(
        &manifest,
        &[
            "\"rejectLinkEntries\": true",
            "\"rejectUnsafePaths\": true",
            "\"maxEntries\": 500",
            "\"maxEntryBytes\": 8388608",
            "\"maxDecompressedBytes\": 104857600",
        ],
    );
}

#[test]
fn config_cannot_open_a_path_escape() {
    let config = super::common::read_repo("contracts/config-schema.json");
    contains_all(
        &config,
        &[
            "\"forbiddenConfiguration\": [\"executable path\", \"shell\", \"URL\", \"redaction relaxation\", \"path escape\"]",
            "\"additionalProperties\": false",
        ],
    );
    let cli = super::common::read_repo("contracts/cli-contract.json");
    contains_all(
        &cli,
        &[
            "\"forbiddenFlags\": [\"--allow-shell\", \"--no-redact\", \"--include-pii\", \"--allow-local-db\"]",
            "\"name\": \"workspace\", \"value\": \"relative-path\"",
        ],
    );
}
