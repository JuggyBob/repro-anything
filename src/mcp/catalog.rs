#![forbid(unsafe_code)]

//! Frozen resource and prompt catalog.
//!
//! Mirrors `contracts/resources-prompts.json`. No raw artifact resource is
//! exposed; every resource is a redacted session view, and all prompts are
//! advisory text that never executes commands.

use serde_json::{Value, json};

use crate::contracts::mcp::RESOURCE_URIS;

pub use crate::contracts::mcp::{PROMPT_NAMES as PROMPTS, RESOURCE_URIS as RESOURCES};

/// Resource-template URIs are identical to the four resource URIs.
pub const RESOURCE_TEMPLATES: [&str; 4] = RESOURCE_URIS;

pub const MODERN_VERSION: &str = "2026-07-28";
pub const LEGACY_VERSION: &str = "2025-11-25";

/// MIME types in frozen resource order: brief, repro, proof, report.
pub const RESOURCE_MIME_TYPES: [&str; 4] = [
    "text/markdown",
    "application/json",
    "application/json",
    "text/markdown",
];

/// Human-readable resource ids in frozen order, matching the contract.
pub const RESOURCE_IDS: [&str; 4] = [
    "session_brief",
    "session_repro",
    "session_proof",
    "session_report",
];

/// The frozen resource list as JSON (no raw artifacts).
#[must_use]
pub fn frozen_resources() -> Value {
    let resources: Vec<Value> = (0..4)
        .map(|i| {
            json!({
                "name": RESOURCE_IDS[i],
                "uri": RESOURCES[i],
                "mimeType": RESOURCE_MIME_TYPES[i],
            })
        })
        .collect();
    Value::Array(resources)
}

/// The frozen resource-template list as JSON.
#[must_use]
pub fn frozen_resource_templates() -> Value {
    let templates: Vec<Value> = (0..4)
        .map(|i| {
            json!({
                "uriTemplate": RESOURCE_TEMPLATES[i],
                "name": RESOURCE_IDS[i],
                "mimeType": RESOURCE_MIME_TYPES[i],
            })
        })
        .collect();
    Value::Array(templates)
}

/// The frozen prompt list as JSON.
#[must_use]
pub fn frozen_prompts() -> Value {
    Value::Array(PROMPTS.iter().map(|name| json!({"name": name})).collect())
}

/// Advertised metadata for `server/discover` in the modern era.
#[must_use]
pub fn discover_metadata() -> Value {
    json!({
        "tools": crate::contracts::mcp::EXPECTED_TOOL_COUNT,
        "resources": frozen_resources(),
        "resourceTemplates": frozen_resource_templates(),
        "prompts": frozen_prompts(),
        "protocolVersions": [MODERN_VERSION, LEGACY_VERSION],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_counts_match_contract() {
        assert_eq!(RESOURCES.len(), 4);
        assert_eq!(RESOURCE_TEMPLATES.len(), 4);
        assert_eq!(PROMPTS.len(), 3);
        assert_eq!(frozen_resources().as_array().map_or(0, Vec::len), 4);
        assert_eq!(frozen_prompts().as_array().map_or(0, Vec::len), 3);
    }

    #[test]
    fn no_raw_artifact_resource() {
        for uri in RESOURCES {
            assert!(uri.starts_with("repro://session/"));
            assert!(!uri.contains("raw"));
        }
    }
}
