//! Independent static tests for the frozen MCP surface contract.
//!
//! These tests read only publishable architect-frozen JSON. Process-level and
//! in-process client probes are added after `cli` and `mcp-server` publish
//! their binaries; no private API is guessed here.

mod jcs;
mod seeded;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::common::{
    field, field_array, field_object, field_str, mcp_contract, mcp_tools, str_set,
};

const SOURCE_SHA256: &str = "93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9";
const MANIFEST_SHA256: &str = "5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c";

const IDEMPOTENT_TOOLS: [&str; 5] = [
    "get_session",
    "list_sessions",
    "session_status",
    "get_span",
    "export_issue",
];
const DESTRUCTIVE_TOOLS: [&str; 3] = ["verify_repro", "gate_session", "run_check"];
const READ_ONLY_TOOLS: [&str; 9] = [
    "detect_artifact",
    "inspect_artifact",
    "validate_artifact",
    "create_brief",
    "get_session",
    "list_sessions",
    "session_status",
    "get_span",
    "doctor",
];

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn tool<'a>(definitions: &'a [Value], name: &str) -> &'a Value {
    definitions
        .iter()
        .find(|definition| field_str(definition, "name") == name)
        .unwrap_or_else(|| panic!("frozen tool {name} is missing"))
}

fn at<'a>(root: &'a Value, path: &[&str]) -> &'a Value {
    let mut current = root;
    for key in path {
        current = current
            .get(key)
            .unwrap_or_else(|| panic!("missing frozen schema path segment {key}"));
    }
    current
}

fn enum_strings(schema: &Value) -> Vec<String> {
    field_array(schema, "enum")
        .iter()
        .map(|value| {
            value
                .as_str()
                .unwrap_or_else(|| panic!("non-string enum member: {value}"))
                .to_owned()
        })
        .collect()
}

#[test]
fn mcp_contract_declares_exactly_sixteen_frozen_tools() {
    let contract = mcp_contract();
    assert_eq!(field(&contract, "toolCount").as_u64(), Some(16));
    assert_eq!(field_array(&contract, "toolNames").len(), 16);
    assert_eq!(
        field_str(&contract, "definitionSource"),
        "contracts/mcp-tools.json"
    );
    assert_eq!(
        field_str(&contract, "rustDefinitionSource"),
        "src/mcp/contracts.rs"
    );
    assert_eq!(field(&contract, "frozen").as_bool(), Some(true));
}

#[test]
fn frozen_definitions_match_the_frozen_tool_roster() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("mcp-tools.json is an array");
    let contract = mcp_contract();
    let declared = str_set(field_array(&contract, "toolNames"));
    let actual: std::collections::BTreeSet<&str> = definitions
        .iter()
        .map(|definition| field_str(definition, "name"))
        .collect();
    assert_eq!(declared, actual);
    assert_eq!(definitions.len(), 16);
}

#[test]
fn every_definition_has_title_description_and_both_schemas() {
    for definition in mcp_tools().as_array().expect("array") {
        let name = field_str(definition, "name");
        assert!(!field_str(definition, "title").is_empty(), "{name} title");
        assert!(
            !field_str(definition, "description").is_empty(),
            "{name} description"
        );
        for schema_key in ["inputSchema", "outputSchema"] {
            let schema = field(definition, schema_key);
            assert_eq!(
                field_str(schema, "$schema"),
                "https://json-schema.org/draft/2020-12/schema",
                "{name} {schema_key} dialect"
            );
            assert_eq!(
                field_str(schema, "type"),
                "object",
                "{name} {schema_key} type"
            );
            assert_eq!(
                field(schema, "additionalProperties").as_bool(),
                Some(false),
                "{name} {schema_key} additionalProperties"
            );
        }
    }
}

#[test]
fn annotations_open_world_hint_is_false_for_all_sixteen_tools() {
    for definition in mcp_tools().as_array().expect("array") {
        let name = field_str(definition, "name");
        let annotations = field(definition, "annotations");
        assert_eq!(
            field(annotations, "openWorldHint").as_bool(),
            Some(false),
            "{name} openWorldHint"
        );
    }
}

#[test]
fn annotations_idempotent_hint_is_true_only_for_tools_ten_through_fourteen() {
    for definition in mcp_tools().as_array().expect("array") {
        let name = field_str(definition, "name");
        let expected = IDEMPOTENT_TOOLS.contains(&name);
        let actual = field(field(definition, "annotations"), "idempotentHint").as_bool();
        assert_eq!(actual, Some(expected), "{name} idempotentHint");
    }
}

#[test]
fn annotations_destructive_hint_is_true_only_for_execution_tools() {
    for definition in mcp_tools().as_array().expect("array") {
        let name = field_str(definition, "name");
        let expected = DESTRUCTIVE_TOOLS.contains(&name);
        let actual = field(field(definition, "annotations"), "destructiveHint").as_bool();
        assert_eq!(actual, Some(expected), "{name} destructiveHint");
    }
}

#[test]
fn annotations_read_only_hint_matches_the_frozen_pessimistic_policy() {
    for definition in mcp_tools().as_array().expect("array") {
        let name = field_str(definition, "name");
        let expected = READ_ONLY_TOOLS.contains(&name);
        let actual = field(field(definition, "annotations"), "readOnlyHint").as_bool();
        assert_eq!(actual, Some(expected), "{name} readOnlyHint");
    }
    let contract = mcp_contract();
    let annotations = field(&contract, "annotations");
    assert_eq!(field(annotations, "pessimistic").as_bool(), Some(true));
    assert_eq!(
        field(annotations, "hintsAreEnforcement").as_bool(),
        Some(false)
    );
}

#[test]
fn result_envelope_requires_structured_content_and_is_error() {
    let contract = mcp_contract();
    let envelope = field(&contract, "resultEnvelope");
    assert_eq!(
        field(envelope, "structuredContentRequired").as_bool(),
        Some(true)
    );
    assert_eq!(field(envelope, "isErrorRequired").as_bool(), Some(true));
    assert_eq!(
        field(envelope, "canonicalNonExecutionVerdictsUseIsErrorFalse").as_bool(),
        Some(true)
    );
    assert_eq!(
        field(envelope, "failuresUseIsErrorTrue").as_bool(),
        Some(true)
    );
    assert_eq!(field_str(envelope, "modernResultType"), "complete");
    assert_eq!(
        field(envelope, "rawArtifactContentExposed").as_bool(),
        Some(false)
    );
}

#[test]
fn protocol_eras_are_frozen_with_mandatory_modern_discovery() {
    let contract = mcp_contract();
    let eras = field_array(&contract, "protocolEras");
    assert_eq!(eras.len(), 2);
    let modern = &eras[0];
    assert_eq!(field_str(modern, "name"), "modern");
    assert_eq!(field_str(modern, "version"), "2026-07-28");
    assert_eq!(field_str(modern, "lifecycle"), "server/discover");
    assert_eq!(field(modern, "initialize").as_bool(), Some(false));
    let legacy = &eras[1];
    assert_eq!(field_str(legacy, "name"), "legacy");
    assert_eq!(field_str(legacy, "version"), "2025-11-25");
    assert_eq!(field_str(legacy, "lifecycle"), "initialize");
    assert_eq!(field(legacy, "initialize").as_bool(), Some(true));
}

#[test]
fn embedded_definition_source_hash_is_frozen() {
    const SOURCE: &[u8] = include_bytes!("../../../contracts/mcp-tools.json");
    assert_eq!(hex_lower(&Sha256::digest(SOURCE)), SOURCE_SHA256);
    assert_eq!(
        field_str(&mcp_contract(), "definitionSourceSha256"),
        SOURCE_SHA256
    );
}

#[test]
fn full_definition_jcs_digest_is_frozen() {
    let definitions = mcp_tools().as_array().expect("array").to_vec();
    let canonical = jcs::canonicalize_sorted_tools(&definitions);
    assert!(!canonical.is_empty());
    assert!(!canonical.ends_with('\n'));
    assert_eq!(
        hex_lower(&Sha256::digest(canonical.as_bytes())),
        MANIFEST_SHA256
    );
    assert_eq!(
        field_str(&mcp_contract(), "manifestDigest"),
        MANIFEST_SHA256
    );
}

#[test]
fn seeded_args_satisfy_every_frozen_input_schema() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    assert_eq!(definitions.len(), 16);
    for definition in definitions {
        let name = field_str(definition, "name");
        let args = seeded::seeded_args(name);
        seeded::validate(
            &args,
            field(definition, "inputSchema"),
            field(definition, "inputSchema"),
        )
        .unwrap_or_else(|error| panic!("seeded args for {name} are invalid: {error}"));
    }
}

#[test]
fn strict_schema_validation_rejects_known_unsafe_or_malformed_args() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let cases: [(&str, Value); 18] = [
        ("detect_artifact", serde_json::json!({})),
        (
            "detect_artifact",
            serde_json::json!({"artifact": {"dataBase64": "dGVzdA=="}, "shell": true}),
        ),
        (
            "detect_artifact",
            serde_json::json!({"artifact": {"dataBase64": "dGVzdA==", "adapter": "none"}}),
        ),
        (
            "inspect_artifact",
            serde_json::json!({"sessionId": "s", "includeRaw": true}),
        ),
        (
            "create_brief",
            serde_json::json!({"sessionId": "s", "budgetTokens": 5000}),
        ),
        (
            "create_brief",
            serde_json::json!({"sessionId": "s", "llmRerank": true}),
        ),
        (
            "verify_repro",
            serde_json::json!({"sessionId": "s", "checkCommand": {"runner": "cargo-test", "argv": ["test"], "commandProvenance": "artifact"}}),
        ),
        (
            "run_check",
            serde_json::json!({"sessionId": "s", "command": {"runner": "cargo-test", "argv": ["test"]}, "commandProvenance": "artifact"}),
        ),
        (
            "list_sessions",
            serde_json::json!({"workspace": "../escape"}),
        ),
        (
            "list_sessions",
            serde_json::json!({"workspace": "/absolute"}),
        ),
        ("list_sessions", serde_json::json!({"workspace": "a\\b"})),
        ("list_sessions", serde_json::json!({"workspace": "a//b"})),
        (
            "list_sessions",
            serde_json::json!({"workspace": "sessions", "limit": 101}),
        ),
        (
            "export_issue",
            serde_json::json!({"sessionId": "s", "format": "markdown", "posted": true}),
        ),
        (
            "export_issue",
            serde_json::json!({"sessionId": "s", "format": "html", "posted": false}),
        ),
        (
            "setup_harness",
            serde_json::json!({"harness": "bash", "version": "1.2.3"}),
        ),
        (
            "setup_harness",
            serde_json::json!({"harness": "codex", "version": "1.2"}),
        ),
        ("get_span", serde_json::json!({"sessionId": "s"})),
    ];
    for (name, args) in cases {
        let definition = tool(definitions, name);
        assert!(
            seeded::validate(
                &args,
                field(definition, "inputSchema"),
                field(definition, "inputSchema"),
            )
            .is_err(),
            "strict schema accepted invalid args for {name}: {args}"
        );
    }
}

#[test]
fn workspace_path_patterns_are_frozen_containment_guards() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let list_pattern = field_str(
        at(
            tool(definitions, "list_sessions"),
            &["inputSchema", "properties", "workspace"],
        ),
        "pattern",
    );
    let doctor_pattern = field_str(
        at(
            tool(definitions, "doctor"),
            &["inputSchema", "properties", "workspace"],
        ),
        "pattern",
    );
    assert_eq!(list_pattern, doctor_pattern);
    assert!(list_pattern.contains("(?!/)"));
    assert!(list_pattern.contains("(?!.*\\.\\.)"));
    assert!(list_pattern.contains("(?!.*[\\\\:])"));
    assert!(list_pattern.contains("(?!.*//)"));
}

#[test]
fn verdict_and_status_enums_match_the_frozen_vocabulary() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let vocabulary = super::common::status_vocabulary();
    let frozen_verdicts: std::collections::BTreeSet<String> =
        enum_strings(field(&vocabulary, "verdict"))
            .into_iter()
            .collect();

    for name in [
        "create_brief",
        "verify_repro",
        "gate_session",
        "doctor",
        "session_status",
    ] {
        let values: std::collections::BTreeSet<String> = enum_strings(at(
            tool(definitions, name),
            &["outputSchema", "properties", "verdict"],
        ))
        .into_iter()
        .collect();
        assert_eq!(values, frozen_verdicts, "{name} verdict enum");
    }
    let listed: std::collections::BTreeSet<String> = enum_strings(at(
        tool(definitions, "list_sessions"),
        &["outputSchema", "$defs", "session", "properties", "verdict"],
    ))
    .into_iter()
    .collect();
    assert_eq!(listed, frozen_verdicts);
}

#[test]
fn brief_ingest_and_internal_status_enums_are_subsets_of_the_vocabulary() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let vocabulary = super::common::status_vocabulary();
    let briefs: std::collections::BTreeSet<String> = enum_strings(field(&vocabulary, "brief"))
        .into_iter()
        .collect();
    let ingests: std::collections::BTreeSet<String> = enum_strings(field(&vocabulary, "ingest"))
        .into_iter()
        .collect();
    let internals: std::collections::BTreeSet<String> =
        enum_strings(field(&vocabulary, "internalCheck"))
            .into_iter()
            .collect();

    let create_brief_status: std::collections::BTreeSet<String> = enum_strings(at(
        tool(definitions, "create_brief"),
        &["outputSchema", "properties", "status"],
    ))
    .into_iter()
    .collect();
    assert_eq!(create_brief_status, briefs);

    for name in ["session_status", "list_sessions"] {
        let path: &[&str] = if name == "session_status" {
            &["outputSchema", "properties", "briefStatus"]
        } else {
            &[
                "outputSchema",
                "$defs",
                "session",
                "properties",
                "briefStatus",
            ]
        };
        let values: std::collections::BTreeSet<String> =
            enum_strings(at(tool(definitions, name), path))
                .into_iter()
                .collect();
        assert_eq!(values, briefs, "{name} briefStatus enum");
    }

    let ingest_status: std::collections::BTreeSet<String> = enum_strings(at(
        tool(definitions, "ingest_artifact"),
        &[
            "outputSchema",
            "$defs",
            "artifact",
            "properties",
            "ingestStatus",
        ],
    ))
    .into_iter()
    .collect();
    assert_eq!(ingest_status, ingests);

    for (name, path) in [
        (
            "gate_session",
            &["outputSchema", "$defs", "check", "properties", "status"][..],
        ),
        (
            "doctor",
            &["outputSchema", "$defs", "check", "properties", "status"][..],
        ),
        (
            "verify_repro",
            &[
                "outputSchema",
                "$defs",
                "run",
                "properties",
                "internalStatus",
            ][..],
        ),
        (
            "run_check",
            &["outputSchema", "properties", "internalStatus"][..],
        ),
    ] {
        let values: std::collections::BTreeSet<String> =
            enum_strings(at(tool(definitions, name), path))
                .into_iter()
                .collect();
        assert_eq!(values, internals, "{name} internal status enum");
    }
}

#[test]
fn taint_state_shape_forbids_an_approval_token() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let state = at(
        tool(definitions, "inspect_artifact"),
        &["outputSchema", "$defs", "state"],
    );
    let required = str_set(field_array(state, "required"));
    assert!(required.contains("taintBlocked"));
    assert!(required.contains("requiresFreshSession"));
    assert!(required.contains("approvalToken"));
    let properties = field_object(state, "properties");
    assert_eq!(field_str(&properties["approvalToken"], "type"), "null");
    assert_eq!(field_str(&properties["taintBlocked"], "type"), "boolean");
    assert_eq!(
        field_str(&properties["requiresFreshSession"], "type"),
        "boolean"
    );

    let session = at(
        tool(definitions, "get_session"),
        &["outputSchema", "properties", "approvalToken"],
    );
    assert_eq!(field_str(session, "type"), "null");
}

#[test]
fn export_issue_is_always_local_and_unposted() {
    let frozen = mcp_tools();
    let definitions = frozen.as_array().expect("array");
    let export = tool(definitions, "export_issue");
    for schema_key in ["inputSchema", "outputSchema"] {
        let posted = at(export, &[schema_key, "properties", "posted"]);
        assert_eq!(
            field(posted, "const").as_bool(),
            Some(false),
            "{schema_key} posted"
        );
    }
}
