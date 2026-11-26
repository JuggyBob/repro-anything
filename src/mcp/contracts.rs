#![forbid(unsafe_code)]

//! Complete frozen MCP tool definitions.
//!
//! The architect-owned JSON source is embedded at compile time. Its RFC 8785
//! JCS SHA-256 must match `TOOL_DEFINITIONS_SHA256` before the server starts.

use std::sync::Arc;

use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde::de::Error as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::contracts::mcp::{EXPECTED_TOOL_COUNT, MCP_ROSTER_COMPLETE};

pub use crate::contracts::mcp::TOOL_DEFINITIONS_SHA256;

pub const DEFINITIONS_SOURCE: &str = include_str!("../../contracts/mcp-tools.json");
pub const DEFINITIONS_SOURCE_SHA256: &str =
    "93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9";
pub const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
pub const LEGACY_PROTOCOL_VERSION: &str = "2025-11-25";

pub const TOOL_NAMES: [&str; EXPECTED_TOOL_COUNT] = [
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

/// Verify the embedded source before constructing or serving definitions.
pub fn verify_definitions_source() -> Result<(), &'static str> {
    if !MCP_ROSTER_COMPLETE {
        return Err("MCP roster is not frozen");
    }
    let digest = Sha256::digest(DEFINITIONS_SOURCE.as_bytes());
    let actual = hex_lower(&digest);
    if actual != DEFINITIONS_SOURCE_SHA256 {
        return Err("MCP tool-definition source digest mismatch");
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[((*byte) >> 4) as usize] as char);
        out.push(HEX[((*byte) & 0x0f) as usize] as char);
    }
    out
}

fn schema_object(value: Value) -> Arc<JsonObject> {
    Arc::new(
        value
            .as_object()
            .cloned()
            .expect("frozen MCP schemas are JSON objects"),
    )
}

/// Construct the exact rmcp 3.11.0 tool definitions from the embedded source.
pub fn frozen_tools() -> Result<Vec<Tool>, serde_json::Error> {
    verify_definitions_source().map_err(serde_json::Error::custom)?;
    let definitions: Vec<Value> = serde_json::from_str(DEFINITIONS_SOURCE)?;
    if definitions.len() != EXPECTED_TOOL_COUNT {
        return Err(serde_json::Error::custom("MCP tool count mismatch"));
    }
    let mut tools = Vec::with_capacity(EXPECTED_TOOL_COUNT);
    for definition in definitions {
        let name = definition["name"]
            .as_str()
            .ok_or_else(|| serde_json::Error::custom("MCP tool name missing"))?
            .to_owned();
        let title = definition["title"].as_str().map(str::to_owned);
        let description = definition["description"]
            .as_str()
            .ok_or_else(|| serde_json::Error::custom("MCP tool description missing"))?
            .to_owned();
        let input_schema = definition["inputSchema"].clone();
        let output_schema = definition.get("outputSchema").cloned();
        let annotations: ToolAnnotations =
            serde_json::from_value(definition["annotations"].clone())?;
        let mut tool =
            Tool::new(name, description, schema_object(input_schema)).with_annotations(annotations);
        if let Some(title) = title {
            tool = tool.with_title(title);
        }
        if let Some(output_schema) = output_schema {
            tool = tool.with_raw_output_schema(schema_object(output_schema));
        }
        tools.push(tool);
    }
    Ok(tools)
}
