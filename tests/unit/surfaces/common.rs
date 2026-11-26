//! Shared static-test helpers for the frozen surface contracts.
//!
//! These helpers only read publishable, architect-frozen JSON contracts. They
//! never read private holdouts and never guess an implementation API.

use std::collections::BTreeSet;

use serde_json::Value;

pub(crate) const FORBIDDEN_USER_FACING: [&str; 6] =
    ["success", "pass", "ok", "green", "verified", "likely"];

pub(crate) fn parse(source: &str, label: &str) -> Value {
    serde_json::from_str(source).unwrap_or_else(|e| panic!("{label} is not valid JSON: {e}"))
}

pub(crate) fn cli_contract() -> Value {
    parse(
        include_str!("../../../contracts/cli-contract.json"),
        "contracts/cli-contract.json",
    )
}

pub(crate) fn mcp_contract() -> Value {
    parse(
        include_str!("../../../contracts/mcp-contract.json"),
        "contracts/mcp-contract.json",
    )
}

pub(crate) fn mcp_tools() -> Value {
    parse(
        include_str!("../../../contracts/mcp-tools.json"),
        "contracts/mcp-tools.json",
    )
}

pub(crate) fn mcp_errors() -> Value {
    parse(
        include_str!("../../../contracts/mcp-errors.json"),
        "contracts/mcp-errors.json",
    )
}

pub(crate) fn resources_prompts() -> Value {
    parse(
        include_str!("../../../contracts/resources-prompts.json"),
        "contracts/resources-prompts.json",
    )
}

pub(crate) fn status_vocabulary() -> Value {
    parse(
        include_str!("../../../contracts/status-vocabulary.json"),
        "contracts/status-vocabulary.json",
    )
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("missing required contract field {key}"))
}

pub(crate) fn field_str<'a>(value: &'a Value, key: &str) -> &'a str {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("contract field {key} is not a string"))
}

pub(crate) fn field_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    field(value, key)
        .as_array()
        .unwrap_or_else(|| panic!("contract field {key} is not an array"))
}

pub(crate) fn field_object<'a>(value: &'a Value, key: &str) -> &'a serde_json::Map<String, Value> {
    field(value, key)
        .as_object()
        .unwrap_or_else(|| panic!("contract field {key} is not an object"))
}

pub(crate) fn str_set(values: &[Value]) -> BTreeSet<&str> {
    values
        .iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("expected a string in array, found {v}"))
        })
        .collect()
}

pub(crate) fn int_set(values: &[Value]) -> BTreeSet<i64> {
    values
        .iter()
        .map(|v| {
            v.as_i64()
                .unwrap_or_else(|| panic!("expected an integer in array, found {v}"))
        })
        .collect()
}

/// Recursively collect every string value stored under `key` anywhere in `value`.
pub(crate) fn collect_strings_under(value: &Value, key: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == key {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_owned());
                    }
                }
                collect_strings_under(v, key, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_strings_under(item, key, out);
            }
        }
        _ => {}
    }
}

/// Tokenize on non-alphanumeric, non-underscore boundaries so that internal
/// status labels such as `verified_red` are not mistaken for the forbidden
/// user-facing label `verified`.
pub(crate) fn forbidden_label_token(text: &str) -> Option<&'static str> {
    let mut token = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            token.push(ch);
        } else {
            if let Some(f) = check_token(&token) {
                return Some(f);
            }
            token.clear();
        }
    }
    check_token(&token)
}

fn check_token(token: &str) -> Option<&'static str> {
    FORBIDDEN_USER_FACING
        .iter()
        .copied()
        .find(|forbidden| *forbidden == token)
}
