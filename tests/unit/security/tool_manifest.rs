//! Full tool-definition digest includes every annotation, and a mismatch
//! refuses to serve. Frozen digest: RFC 8785 JCS SHA-256 of the complete
//! tools array sorted by name, no trailing newline.

use super::common::{contains_all, count, read_repo};

const FROZEN_MANIFEST_DIGEST: &str =
    "5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c";
const FROZEN_SOURCE_DIGEST: &str =
    "93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9";

const TOOL_NAMES: &[&str] = &[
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

#[test]
fn manifest_digest_is_frozen_across_mcp_contract_and_manifest() {
    let manifest = read_repo("contracts/tool-manifest.json");
    let mcp = read_repo("contracts/mcp-contract.json");
    let digest = format!("\"currentDigest\": \"{FROZEN_MANIFEST_DIGEST}\"");
    let mirrored = format!("\"manifestDigest\": \"{FROZEN_MANIFEST_DIGEST}\"");
    contains_all(
        &manifest,
        &[
            &digest,
            &format!("\"sourceSha256\": \"{FROZEN_SOURCE_DIGEST}\""),
            "\"canonicalization\": \"RFC 8785 JCS with recursive object-key sorting by UTF-16 code units\"",
            "\"algorithm\": \"SHA-256\"",
            "\"trailingNewlineBeforeHash\": false",
            "\"includeAbsentFields\": false",
            "\"embeddedAtCompileTime\": true",
            "\"checkedBeforeServe\": true",
            "\"mismatchAction\": \"refuse serve\"",
        ],
    );
    assert!(
        mcp.contains(&mirrored),
        "fail-closed: MCP contract manifest digest drifted"
    );
    assert!(
        mcp.contains("\"toolCount\": 16"),
        "fail-closed: MCP tool count is not frozen at 16"
    );
}

#[test]
fn hashed_fields_explicitly_include_all_annotations() {
    let manifest = read_repo("contracts/tool-manifest.json");
    assert!(
        manifest.contains(
            "\"includeFields\": [\"name\", \"title\", \"description\", \"inputSchema\", \"outputSchema\", \"annotations\", \"icons\", \"meta\", \"_meta\"]"
        ),
        "fail-closed: the full-definition hash omits annotations"
    );
}

#[test]
fn every_tool_definition_carries_frozen_annotations() {
    let tools = read_repo("contracts/mcp-tools.json");
    assert_eq!(
        count(&tools, "\"annotations\": {"),
        16,
        "fail-closed: every one of the 16 tools must carry an annotations object"
    );
    assert_eq!(
        count(&tools, "\"openWorldHint\": false"),
        16,
        "fail-closed: openWorldHint must be false on every tool"
    );
    assert_eq!(
        count(&tools, "\"idempotentHint\": true"),
        5,
        "fail-closed: idempotentHint is true only for tools 10-14"
    );
    assert_eq!(
        count(&tools, "\"destructiveHint\": true"),
        3,
        "fail-closed: destructiveHint is true only for tools 7-9"
    );
    assert_eq!(
        count(&tools, "\"posted\": {\"const\": false}"),
        2,
        "fail-closed: issue export must never post"
    );
}

#[test]
fn all_sixteen_frozen_tool_names_are_present() {
    let tools = read_repo("contracts/mcp-tools.json");
    let contract = read_repo("contracts/mcp-contract.json");
    assert_eq!(
        TOOL_NAMES.len(),
        16,
        "fail-closed: tool-name table is incomplete"
    );
    for name in TOOL_NAMES {
        let definition = format!("\"name\": \"{name}\"");
        assert!(
            tools.contains(&definition),
            "fail-closed: tool definition {name} is missing"
        );
        let listed = format!("\"{name}\"");
        assert!(
            contract.contains(&listed),
            "fail-closed: tool {name} is missing from the frozen contract list"
        );
    }
}
