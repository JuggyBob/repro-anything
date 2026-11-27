#![forbid(unsafe_code)]

//! MCP contract: 16 tools, JSON Schema 2020-12, pessimistic annotations,
//! resources/prompts, error codes, result envelope, and the signed definitions
//! receipt.

use repro_anything::contracts::status::Verdict;

use crate::helpers::{field, json, string_array};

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
const IDEMPOTENT: &[&str] = &[
    "get_session",
    "list_sessions",
    "session_status",
    "get_span",
    "export_issue",
];
const DESTRUCTIVE: &[&str] = &["verify_repro", "gate_session", "run_check"];

fn tools() -> Vec<serde_json::Value> {
    json("contracts/mcp-tools.json")
        .as_array()
        .expect("frozen tool array")
        .clone()
}

fn annotations_with(flag: &str) -> Vec<String> {
    tools()
        .iter()
        .filter(|tool| {
            field(field(tool, "annotations"), flag)
                .as_bool()
                .unwrap_or(false)
        })
        .map(|tool| field(tool, "name").as_str().expect("name").to_owned())
        .collect()
}

#[test]
fn frozen_tool_roster_is_exactly_sixteen_and_ordered() {
    let contract = json("contracts/mcp-contract.json");
    assert_eq!(field(&contract, "toolCount").as_u64(), Some(16));
    assert_eq!(string_array(&contract, "toolNames"), TOOL_NAMES);
    let definitions = tools();
    assert_eq!(definitions.len(), 16);
    let names: Vec<&str> = definitions
        .iter()
        .map(|tool| field(tool, "name").as_str().expect("name"))
        .collect();
    assert_eq!(names, TOOL_NAMES);
}

#[test]
fn every_tool_has_full_json_schema_2020_12_input_and_output() {
    for tool in tools() {
        let name = field(&tool, "name").as_str().expect("name");
        assert!(!field(&tool, "title").as_str().expect("title").is_empty());
        assert!(
            !field(&tool, "description")
                .as_str()
                .expect("description")
                .is_empty()
        );
        for side in ["inputSchema", "outputSchema"] {
            let schema = field(&tool, side);
            assert_eq!(
                field(schema, "$schema").as_str(),
                Some("https://json-schema.org/draft/2020-12/schema"),
                "wrong schema dialect for {name}/{side}"
            );
            assert_eq!(field(schema, "type").as_str(), Some("object"));
            assert!(field(schema, "properties").is_object());
            assert_eq!(
                schema.get("additionalProperties").and_then(|v| v.as_bool()),
                Some(false)
            );
        }
    }
}

#[test]
fn annotation_policy_is_pessimistic_and_frozen() {
    let annotated = annotations_with("idempotentHint");
    assert_eq!(annotated.len(), IDEMPOTENT.len());
    for name in IDEMPOTENT {
        assert!(annotated.iter().any(|value| value == name));
    }
    let destructive = annotations_with("destructiveHint");
    assert_eq!(destructive.len(), DESTRUCTIVE.len());
    for name in DESTRUCTIVE {
        assert!(destructive.iter().any(|value| value == name));
    }
    assert_eq!(annotations_with("openWorldHint").len(), 0);
    for tool in tools() {
        let name = field(&tool, "name").as_str().expect("name");
        let annotations = field(&tool, "annotations");
        assert_eq!(
            annotations.get("openWorldHint").and_then(|v| v.as_bool()),
            Some(false),
            "{name} must not hint an open world"
        );
        for key in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                annotations.get(key).and_then(|v| v.as_bool()).is_some(),
                "{name} is missing annotation {key}"
            );
        }
    }
    let contract = json("contracts/mcp-contract.json");
    let policy = field(&contract, "annotations");
    assert_eq!(
        policy.get("pessimistic").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(field(policy, "openWorldHint").as_bool(), Some(false));
    assert_eq!(
        string_array(policy, "idempotentHintTrueOnlyFor"),
        IDEMPOTENT
    );
    assert_eq!(
        string_array(policy, "destructiveHintTrueOnlyFor"),
        DESTRUCTIVE
    );
    assert_eq!(
        policy.get("hintsAreEnforcement").and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn result_envelope_and_protocol_eras_are_frozen() {
    let contract = json("contracts/mcp-contract.json");
    let envelope = field(&contract, "resultEnvelope");
    for key in [
        "structuredContentRequired",
        "isErrorRequired",
        "canonicalNonExecutionVerdictsUseIsErrorFalse",
        "failuresUseIsErrorTrue",
        "rawArtifactContentExposed",
    ] {
        assert!(
            envelope.get(key).and_then(|v| v.as_bool()).is_some(),
            "result envelope lost {key}"
        );
    }
    assert_eq!(
        envelope
            .get("structuredContentRequired")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        envelope.get("isErrorRequired").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        envelope
            .get("canonicalNonExecutionVerdictsUseIsErrorFalse")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        envelope
            .get("failuresUseIsErrorTrue")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        field(envelope, "modernResultType").as_str(),
        Some("complete")
    );
    assert_eq!(
        envelope
            .get("rawArtifactContentExposed")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let eras = field(&contract, "protocolEras").as_array().expect("eras");
    assert_eq!(eras.len(), 2);
    assert_eq!(field(&eras[0], "name").as_str(), Some("modern"));
    assert_eq!(field(&eras[0], "version").as_str(), Some("2026-07-28"));
    assert_eq!(
        field(&eras[0], "lifecycle").as_str(),
        Some("server/discover")
    );
    assert_eq!(
        eras[0].get("initialize").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(field(&eras[1], "name").as_str(), Some("legacy"));
    assert_eq!(field(&eras[1], "version").as_str(), Some("2025-11-25"));
    assert_eq!(field(&eras[1], "lifecycle").as_str(), Some("initialize"));
    assert_eq!(
        eras[1].get("initialize").and_then(|v| v.as_bool()),
        Some(true)
    );
}

#[test]
fn resources_and_prompts_are_frozen_with_no_raw_artifacts() {
    let contract = json("contracts/resources-prompts.json");
    assert_eq!(
        contract
            .get("rawArtifactsExposed")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let resources = field(&contract, "resources").as_array().expect("resources");
    assert_eq!(resources.len(), 4);
    let uris: Vec<&str> = resources
        .iter()
        .map(|resource| field(resource, "uri").as_str().expect("uri"))
        .collect();
    assert_eq!(
        uris,
        vec![
            "repro://session/{sessionId}/brief",
            "repro://session/{sessionId}/repro",
            "repro://session/{sessionId}/proof",
            "repro://session/{sessionId}/report"
        ]
    );
    assert_eq!(
        field(&contract, "resourceTemplates")
            .as_array()
            .expect("templates")
            .len(),
        4
    );
    let prompts = field(&contract, "prompts").as_array().expect("prompts");
    assert_eq!(prompts.len(), 3);
    let names: Vec<&str> = prompts
        .iter()
        .map(|prompt| field(prompt, "name").as_str().expect("prompt name"))
        .collect();
    assert_eq!(names, vec!["repro.triage", "repro.explain", "repro.fix"]);
    let discover = field(&contract, "discover");
    assert_eq!(
        discover.get("mandatoryForModern").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        string_array(discover, "advertises"),
        vec![
            "tools",
            "resources",
            "resourceTemplates",
            "prompts",
            "protocolVersions"
        ]
    );
}

#[test]
fn error_codes_and_envelope_are_frozen() {
    let errors = json("contracts/mcp-errors.json");
    let protocol = field(&errors, "protocolCodes")
        .as_array()
        .expect("protocol codes");
    let protocol_values: Vec<i64> = protocol
        .iter()
        .map(|entry| field(entry, "code").as_i64().expect("code"))
        .collect();
    assert_eq!(protocol_values, vec![-32602, -32022]);
    let products = field(&errors, "productCodes")
        .as_array()
        .expect("product codes");
    assert_eq!(products.len(), 10);
    let values: Vec<i64> = products
        .iter()
        .map(|entry| field(entry, "code").as_i64().expect("code"))
        .collect();
    assert_eq!(
        values,
        vec![
            -32001, -32002, -32003, -32004, -32005, -32006, -32007, -32008, -32009, -32010
        ]
    );
    assert_eq!(
        products[0]
            .get("truncationMetadataRequired")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let envelope = field(&errors, "errorEnvelope");
    assert_eq!(
        string_array(envelope, "required"),
        vec!["code", "message", "retryable", "details"]
    );
    assert_eq!(
        field(field(envelope, "properties"), "message")
            .get("maxLength")
            .and_then(|v| v.as_u64()),
        Some(8192)
    );
}

#[test]
fn export_issue_is_always_posted_false() {
    let definitions = tools();
    let export = definitions
        .iter()
        .find(|tool| field(tool, "name").as_str() == Some("export_issue"))
        .expect("export_issue definition");
    for side in ["inputSchema", "outputSchema"] {
        let posted = field(field(field(export, side), "properties"), "posted");
        assert_eq!(posted.get("const").and_then(|v| v.as_bool()), Some(false));
    }
    let receipt = json("tests/fixtures/setup/mcp-server-definitions.json");
    assert_eq!(receipt.get("posted").and_then(|v| v.as_bool()), Some(false));
}

#[test]
fn frozen_definitions_receipt_matches_the_authoritative_contract() {
    let receipt = json("tests/fixtures/setup/mcp-server-definitions.json");
    assert_eq!(field(&receipt, "toolCount").as_u64(), Some(16));
    assert_eq!(string_array(&receipt, "toolNames"), TOOL_NAMES);
    assert_eq!(
        field(&receipt, "sourceSha256").as_str(),
        Some("93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9")
    );
    assert_eq!(
        field(&receipt, "jcsDigest").as_str(),
        Some("5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c")
    );
    assert_eq!(
        field(&receipt, "definitionSource").as_str(),
        Some("contracts/mcp-tools.json")
    );
    let body = field(&receipt, "tools").as_array().expect("receipt tools");
    assert_eq!(body.len(), 16);
    assert_eq!(
        string_array(&receipt, "toolNames"),
        body.iter()
            .map(|tool| field(tool, "name").as_str().expect("name").to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        field(&receipt, "resources")
            .as_array()
            .expect("resources")
            .len(),
        4
    );
    assert_eq!(
        field(&receipt, "resourceTemplates")
            .as_array()
            .expect("templates")
            .len(),
        4
    );
    assert_eq!(
        field(&receipt, "prompts")
            .as_array()
            .expect("prompts")
            .len(),
        3
    );
    let envelope = field(&receipt, "resultEnvelope");
    assert_eq!(
        field(envelope, "modernResultType").as_str(),
        Some("complete")
    );
    assert_eq!(
        envelope
            .get("rawArtifactContentExposed")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let sdk = field(&receipt, "sdk");
    assert_eq!(field(sdk, "rmcp").as_str(), Some("3.11.0"));
    assert_eq!(field(sdk, "schemars").as_str(), Some("1.2.3"));
    assert_eq!(field(sdk, "serde").as_str(), Some("1.0.229"));
}

#[test]
fn canonical_verdicts_cover_every_product_status_without_forbidden_labels() {
    let verdicts = [
        Verdict::Reproduced,
        Verdict::NotReproduced,
        Verdict::Inconclusive,
        Verdict::FixProven,
        Verdict::Error,
        Verdict::Blocked,
        Verdict::NeedsInput,
        Verdict::Unsupported,
    ];
    let labels = verdicts
        .iter()
        .map(|verdict| {
            serde_json::to_value(verdict)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    let vocab = json("contracts/status-vocabulary.json");
    let vocabulary = string_array(field(&vocab, "verdict"), "enum");
    assert_eq!(labels, vocabulary);
}
