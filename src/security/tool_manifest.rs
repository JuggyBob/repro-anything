#![forbid(unsafe_code)]

//! Full tool-definition digest verification.
//!
//! The digest is RFC 8785 JCS SHA-256 of the COMPLETE tool array sorted by
//! name, including every annotation and all present metadata, with no trailing
//! newline. The frozen digest is embedded at compile time and checked before
//! the MCP server serves; a mismatch refuses serve.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::contracts::mcp::ToolDefinition;
use crate::security::error::{SecurityError, SecurityResult};

/// Frozen full-definition digest from `CONTRACTS.md` §10 / `contracts/mcp-contract.json`.
pub const FROZEN_TOOL_DEFINITIONS_SHA256: &str =
    "5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c";

/// The frozen source is embedded at compile time; no runtime file read, no
/// network fetch, no artifact-derived path.
pub const EMBEDDED_SOURCE: &str = include_str!("../../contracts/mcp-tools.json");

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0A}' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\u{0D}' => out.push_str("\\r"),
            c if c <= '\u{1F}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// RFC 8785 JCS canonical serialization. Object keys sort by UTF-16 code
/// units; numbers use shortest round-trip form (the frozen definitions use
/// integers only); no insignificant whitespace is emitted.
fn canonicalize(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                out.push_str(&integer.to_string());
            } else if let Some(unsigned) = number.as_u64() {
                out.push_str(&unsigned.to_string());
            } else if let Some(float) = number.as_f64() {
                // Not reachable for the frozen integer-only tool definitions.
                out.push_str(&serde_json::to_string(&float).unwrap_or_default());
            }
        }
        Value::String(text) => write_json_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                canonicalize(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| {
                left.encode_utf16()
                    .collect::<Vec<u16>>()
                    .cmp(&right.encode_utf16().collect::<Vec<u16>>())
            });
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_string(out, key);
                out.push(':');
                canonicalize(item, out);
            }
            out.push('}');
        }
    }
}

/// JCS canonical bytes for any JSON value.
#[must_use]
pub fn jcs_canonicalize(value: &Value) -> String {
    let mut out = String::new();
    canonicalize(value, &mut out);
    out
}

/// SHA-256 of the JCS canonical form, lowercase hex.
#[must_use]
pub fn canonical_sha256(value: &Value) -> String {
    let canonical = jcs_canonicalize(value);
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Runtime definitions serialize absent optional fields as explicit `null`.
/// The frozen source contains no null members, so those serialization-only
/// nulls are removed before hashing. All present annotations are retained.
fn strip_absent_nulls(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, item| !item.is_null());
            for item in map.values_mut() {
                strip_absent_nulls(item);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_absent_nulls(item);
            }
        }
        _ => {}
    }
}

fn sort_by_name(values: &mut [Value]) {
    values.sort_by(|left, right| {
        let lhs = left.get("name").and_then(Value::as_str).unwrap_or("");
        let rhs = right.get("name").and_then(Value::as_str).unwrap_or("");
        lhs.cmp(rhs)
    });
}

/// Check the compile-time embedded frozen source against the embedded digest.
/// This proves the hash and the source cannot drift independently.
pub fn verify_embedded_source() -> SecurityResult<String> {
    let mut parsed: Value =
        serde_json::from_str(EMBEDDED_SOURCE).map_err(|_| SecurityError::InvalidConfiguration)?;
    strip_absent_nulls(&mut parsed);
    let Some(items) = parsed.as_array_mut() else {
        return Err(SecurityError::InvalidConfiguration);
    };
    sort_by_name(items);
    let digest = canonical_sha256(&parsed);
    if digest == FROZEN_TOOL_DEFINITIONS_SHA256 {
        Ok(digest)
    } else {
        Err(SecurityError::ManifestMismatch)
    }
}

/// Verify runtime tool definitions before serve. Any changed, added, or
/// removed annotation or metadata field changes the digest and refuses serve.
pub fn verify_runtime_definitions(definitions: &[ToolDefinition]) -> SecurityResult<String> {
    let mut values: Vec<Value> = definitions
        .iter()
        .map(|definition| {
            serde_json::to_value(definition).map_err(|_| SecurityError::InvalidConfiguration)
        })
        .collect::<SecurityResult<Vec<_>>>()?;
    for value in &mut values {
        strip_absent_nulls(value);
    }
    sort_by_name(&mut values);
    let digest = canonical_sha256(&Value::Array(values));
    if digest == FROZEN_TOOL_DEFINITIONS_SHA256 {
        Ok(digest)
    } else {
        Err(SecurityError::ManifestMismatch)
    }
}

/// Fail-closed wrapper intended for the MCP `serve` entry point.
pub fn verify_before_serve(definitions: &[ToolDefinition]) -> SecurityResult<()> {
    verify_embedded_source()?;
    verify_runtime_definitions(definitions)?;
    Ok(())
}

/// Deterministic content of `security/tool-manifest.sha256`.
#[must_use]
pub fn manifest_line() -> String {
    format!("{FROZEN_TOOL_DEFINITIONS_SHA256}  contracts/mcp-tools.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_source_matches_frozen_digest() {
        assert_eq!(
            verify_embedded_source().unwrap(),
            FROZEN_TOOL_DEFINITIONS_SHA256
        );
    }

    #[test]
    fn jcs_sorts_keys_by_utf16_code_units() {
        assert_eq!(
            jcs_canonicalize(&serde_json::json!({"b":1,"a":2})),
            "{\"a\":2,\"b\":1}"
        );
    }
}
