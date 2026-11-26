#![forbid(unsafe_code)]

//! Full tool-definition hash: RFC 8785 JCS SHA-256 over the complete 16-tool
//! array including all annotations, embedded at compile time and checked
//! before serve.

use repro_anything::contracts::mcp::ToolDefinition;
use repro_anything::security as sec;

use crate::helpers::{
    assert_sha256_hex, field, jcs, json, read_bytes, read_repo, sha256_hex, string_array,
    tool_definitions_digest,
};

const DIGEST: &str = "5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c";
const SOURCE: &str = "93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9";

#[test]
fn full_definition_digest_is_independently_reproduced() {
    assert_eq!(tool_definitions_digest(), DIGEST);
    assert_eq!(sha256_hex(&read_bytes("contracts/mcp-tools.json")), SOURCE);
    assert_sha256_hex(DIGEST);
    assert_sha256_hex(SOURCE);
}

#[test]
fn manifest_authority_fields_are_frozen() {
    let manifest = json("contracts/tool-manifest.json");
    assert_eq!(field(&manifest, "contractVersion").as_str(), Some("1.1.0"));
    assert_eq!(field(&manifest, "algorithm").as_str(), Some("SHA-256"));
    assert_eq!(
        field(&manifest, "canonicalization").as_str(),
        Some("RFC 8785 JCS with recursive object-key sorting by UTF-16 code units")
    );
    assert_eq!(
        field(&manifest, "source").as_str(),
        Some("contracts/mcp-tools.json")
    );
    assert_eq!(field(&manifest, "sourceSha256").as_str(), Some(SOURCE));
    assert_eq!(field(&manifest, "currentDigest").as_str(), Some(DIGEST));
    assert_eq!(
        string_array(&manifest, "includeFields"),
        vec![
            "name",
            "title",
            "description",
            "inputSchema",
            "outputSchema",
            "annotations",
            "icons",
            "meta",
            "_meta"
        ]
    );
    assert_eq!(
        manifest
            .get("includeAbsentFields")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        manifest
            .get("trailingNewlineBeforeHash")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        manifest
            .get("embeddedAtCompileTime")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        manifest.get("checkedBeforeServe").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        field(&manifest, "mismatchAction").as_str(),
        Some("refuse serve")
    );
    assert_eq!(
        field(&manifest, "manifestLine").as_str(),
        Some("<lowercase-sha256>  contracts/mcp-tools.json")
    );
}

#[test]
fn product_manifest_constants_and_line_are_frozen() {
    assert_eq!(sec::FROZEN_TOOL_DEFINITIONS_SHA256, DIGEST);
    let line = sec::manifest_line();
    assert_eq!(line, format!("{DIGEST}  contracts/mcp-tools.json"));
    assert!(!line.ends_with('\n'));
    assert_eq!(
        sec::verify_embedded_source().expect("embedded source"),
        DIGEST
    );
    let text = read_repo("contracts/tool-manifest.json");
    assert!(text.contains(DIGEST));
    let signed = read_repo("security/tool-manifest.sha256");
    assert!(signed.contains(&line), "signed manifest line drifted");
    assert!(
        signed.contains(SOURCE),
        "signed manifest source hash drifted"
    );
}

#[test]
fn every_annotation_is_inside_the_hashed_definition() {
    let tools = json("contracts/mcp-tools.json");
    let array = tools.as_array().expect("tool array");
    let mut sorted = array.clone();
    sorted.sort_by(|left, right| {
        field(left, "name")
            .as_str()
            .expect("name")
            .cmp(field(right, "name").as_str().expect("name"))
    });
    let canonical = jcs(&serde_json::Value::Array(sorted));
    assert_eq!(sha256_hex(canonical.as_bytes()), DIGEST);
    for tool in array {
        let annotations = field(tool, "annotations");
        let encoded = jcs(annotations);
        assert!(
            canonical.contains(&encoded),
            "annotations were excluded from the digest"
        );
    }
}

#[test]
fn runtime_definitions_verify_before_serve() {
    let text = read_repo("contracts/mcp-tools.json");
    let definitions: Vec<ToolDefinition> =
        serde_json::from_str(&text).expect("parse frozen tool definitions");
    assert_eq!(definitions.len(), 16);
    assert_eq!(
        sec::verify_runtime_definitions(&definitions).expect("runtime"),
        DIGEST
    );
    assert!(sec::verify_before_serve(&definitions).is_ok());
}

#[test]
fn changed_annotation_changes_the_digest_and_refuses_serve() {
    let text = read_repo("contracts/mcp-tools.json");
    let mut definitions: Vec<ToolDefinition> =
        serde_json::from_str(&text).expect("parse frozen tool definitions");
    let before = sec::canonical_sha256(
        &serde_json::to_value(&definitions[0]).expect("serialize frozen tool"),
    );
    definitions[0].annotations.open_world_hint = true;
    let after = sec::canonical_sha256(
        &serde_json::to_value(&definitions[0]).expect("serialize changed tool"),
    );
    assert_ne!(before, after, "an annotation change must change the digest");
    assert!(
        sec::verify_runtime_definitions(&definitions).is_err(),
        "fail-closed: an annotation change must refuse serve"
    );
    assert!(sec::verify_before_serve(&definitions).is_err());
}

#[test]
fn jcs_serialization_sorts_keys_and_escapes_control_characters() {
    assert_eq!(
        jcs(&serde_json::json!({"b": 1, "a": 2})),
        "{\"a\":2,\"b\":1}"
    );
    assert_eq!(
        jcs(&serde_json::json!([{"z": "x\ny", "a": 1}])),
        "[{\"a\":1,\"z\":\"x\\ny\"}]"
    );
    assert_eq!(
        sec::jcs_canonicalize(&serde_json::json!({"b": 1, "a": 2})),
        "{\"a\":2,\"b\":1}"
    );
}
