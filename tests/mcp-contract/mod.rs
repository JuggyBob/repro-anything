//! Independent static tests for MCP errors, resources/prompts and stdio purity.
//!
//! These guard the frozen contract values that later process-level and
//! Inspector probes must observe; no implementation API is guessed.

use std::collections::BTreeSet;

use super::common::{
    field, field_array, field_str, mcp_contract, mcp_errors, resources_prompts, str_set,
};

#[test]
fn protocol_and_product_error_codes_are_frozen() {
    let errors = mcp_errors();
    let protocol: BTreeSet<i64> = field_array(&errors, "protocolCodes")
        .iter()
        .map(|entry| field(entry, "code").as_i64().unwrap())
        .collect();
    assert_eq!(protocol, [-32602, -32022].into_iter().collect());
    let product: BTreeSet<i64> = field_array(&errors, "productCodes")
        .iter()
        .map(|entry| field(entry, "code").as_i64().unwrap())
        .collect();
    assert_eq!(product, (-32010..=-32001).collect::<BTreeSet<i64>>());
    let budget = field_array(&errors, "productCodes")
        .iter()
        .find(|entry| field(entry, "code").as_i64() == Some(-32001))
        .expect("-32001 is frozen");
    assert_eq!(
        field(budget, "truncationMetadataRequired").as_bool(),
        Some(true)
    );
}

#[test]
fn error_envelope_requires_four_fields_and_rejects_unknown_members() {
    let errors = mcp_errors();
    let envelope = field(&errors, "errorEnvelope");
    assert_eq!(
        str_set(field_array(envelope, "required")),
        ["code", "details", "message", "retryable"]
            .into_iter()
            .collect()
    );
    assert_eq!(
        field(envelope, "additionalProperties").as_bool(),
        Some(false)
    );
    let properties = envelope["properties"]
        .as_object()
        .expect("properties object");
    assert_eq!(
        field(&properties["message"], "maxLength").as_u64(),
        Some(8192)
    );
    assert_eq!(field_str(&properties["code"], "type"), "integer");
    assert_eq!(field_str(&properties["retryable"], "type"), "boolean");
    assert_eq!(field_str(&properties["details"], "type"), "object");
}

#[test]
fn resources_are_four_contained_views_with_no_raw_artifact() {
    let contract = resources_prompts();
    assert_eq!(
        field(&contract, "rawArtifactsExposed").as_bool(),
        Some(false)
    );
    let resources = field_array(&contract, "resources");
    assert_eq!(resources.len(), 4);
    let uris: BTreeSet<&str> = resources
        .iter()
        .map(|resource| field_str(resource, "uri"))
        .collect();
    let expected: BTreeSet<&str> = [
        "repro://session/{sessionId}/brief",
        "repro://session/{sessionId}/repro",
        "repro://session/{sessionId}/proof",
        "repro://session/{sessionId}/report",
    ]
    .into_iter()
    .collect();
    assert_eq!(uris, expected);
    for resource in resources {
        assert!(!field_str(resource, "uri").contains("raw"));
        assert!(!field_str(resource, "name").contains("raw"));
    }
}

#[test]
fn resource_templates_match_the_four_frozen_resources() {
    let contract = resources_prompts();
    let templates = field_array(&contract, "resourceTemplates");
    assert_eq!(templates.len(), 4);
    let template_uris: BTreeSet<&str> = templates
        .iter()
        .map(|template| field_str(template, "uriTemplate"))
        .collect();
    let resource_uris: BTreeSet<&str> = field_array(&contract, "resources")
        .iter()
        .map(|resource| field_str(resource, "uri"))
        .collect();
    assert_eq!(template_uris, resource_uris);
}

#[test]
fn prompts_are_exactly_the_three_frozen_names() {
    let resources = resources_prompts();
    let prompts = field_array(&resources, "prompts");
    assert_eq!(prompts.len(), 3);
    let names: BTreeSet<&str> = prompts
        .iter()
        .map(|prompt| field_str(prompt, "name"))
        .collect();
    assert_eq!(
        names,
        ["repro.explain", "repro.fix", "repro.triage"]
            .into_iter()
            .collect()
    );
    for prompt in prompts {
        assert!(!field_str(prompt, "description").is_empty());
        assert!(field_array(prompt, "arguments").len() <= 2);
    }
}

#[test]
fn discover_advertises_frozen_metadata_and_is_mandatory_for_modern() {
    let contract = resources_prompts();
    let discover = field(&contract, "discover");
    assert_eq!(field(discover, "mandatoryForModern").as_bool(), Some(true));
    assert_eq!(
        str_set(field_array(discover, "advertises")),
        [
            "protocolVersions",
            "prompts",
            "resourceTemplates",
            "resources",
            "tools"
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn transport_is_stdio_with_jsonrpc_only_stdout_and_stderr_logs() {
    let contract = mcp_contract();
    let transport = field(&contract, "transport");
    assert_eq!(field_str(transport, "kind"), "stdio");
    assert_eq!(
        field_str(transport, "stdout"),
        "compact NDJSON JSON-RPC only"
    );
    assert_eq!(field_str(transport, "logs"), "stderr");
}

#[test]
fn sdk_pins_are_frozen() {
    let contract = mcp_contract();
    let sdk = field(&contract, "sdk");
    assert_eq!(field_str(sdk, "rmcp"), "3.11.0");
    assert_eq!(field_str(sdk, "schemars"), "1.2.3");
    assert_eq!(field_str(sdk, "serde"), "1.0.229");
}

/// The compact-line detector used by the future spawned-stdio probes. It is
/// intentionally strict: exact `jsonrpc` prefix, one envelope discriminant,
/// no BOM, no ANSI escape, no batch array.
fn is_compact_jsonrpc_line(line: &str) -> bool {
    if line.starts_with('\u{feff}') || line.contains('\u{1b}') || line.starts_with('[') {
        return false;
    }
    let shape = regex::Regex::new(r#"^\{"jsonrpc":"2\.0",.*\}$"#).expect("frozen NDJSON regex");
    if !shape.is_match(line) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    let object = value.as_object().expect("shape guarantees an object");
    let discriminants = ["method", "result", "error"]
        .iter()
        .filter(|key| object.contains_key(**key))
        .count();
    discriminants == 1
}

#[test]
fn ndjson_purity_detector_accepts_only_frozen_envelope_shape() {
    assert!(is_compact_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#
    ));
    assert!(is_compact_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#
    ));
    assert!(is_compact_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602}}"#
    ));

    assert!(!is_compact_jsonrpc_line(
        r#"{"jsonrpc": "2.0","id":1,"method":"tools/list"}"#
    ));
    assert!(!is_compact_jsonrpc_line(
        r#"[{"jsonrpc":"2.0","method":"tools/list"}]"#
    ));
    assert!(!is_compact_jsonrpc_line(
        r#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#
    ));
    assert!(!is_compact_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"x","result":null}"#
    ));
    assert!(!is_compact_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1}"#));
    assert!(!is_compact_jsonrpc_line(
        "\u{feff}{\"jsonrpc\":\"2.0\",\"method\":\"x\"}"
    ));
    assert!(!is_compact_jsonrpc_line(
        "\u{1b}[31m{\"jsonrpc\":\"2.0\",\"method\":\"x\"}"
    ));
    assert!(!is_compact_jsonrpc_line(""));
}
