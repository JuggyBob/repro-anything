#![forbid(unsafe_code)]

//! Pure value helpers. No secrets are scanned here; values are already
//! redacted by the security pre-pass before this module is reached.

use serde_json::Value;

/// Recursively sorts object members so serialization is independent of the
/// input member order and of serde_json's `preserve_order` feature.
pub(crate) fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for key in keys {
                if let Some(child) = map.get(key) {
                    sorted.insert(key.clone(), canonical(child));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        _ => value.clone(),
    }
}

/// Compact, deterministic rendering of any JSON value.
pub(crate) fn render(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(true) => "true".to_owned(),
        Value::Bool(false) => "false".to_owned(),
        Value::Null => "null".to_owned(),
        Value::Array(_) | Value::Object(_) => {
            serde_json::to_string(&canonical(value)).unwrap_or_default()
        }
    }
}

/// String field of an object, empty when absent or not a string.
pub(crate) fn string_field(object: &Value, key: &str) -> String {
    object
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Integer field rendered as a decimal string, when present.
pub(crate) fn number_field(object: &Value, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
}
