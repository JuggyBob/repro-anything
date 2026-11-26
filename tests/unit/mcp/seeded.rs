//! Schema-valid seeded arguments for all 16 frozen MCP tools plus a small
//! fail-closed JSON Schema 2020-12 subset validator used by static tests.
//!
//! No implementation API is guessed: everything is derived from
//! `contracts/mcp-tools.json`.

use serde_json::{Value, json};

fn type_matches(instance: &Value, kind: &str) -> bool {
    match kind {
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "string" => instance.is_string(),
        "number" => instance.is_number(),
        "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
        "boolean" => instance.is_boolean(),
        "null" => instance.is_null(),
        other => panic!("unsupported frozen schema type: {other}"),
    }
}

/// Path-valued workspace fields use a look-ahead pattern that the Rust
/// `regex` crate cannot compile. Encode its frozen containment semantics
/// directly: relative, no parent traversal, no separators, no drive/UNC.
fn workspace_is_contained(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('/')
        && !text.contains("..")
        && !text.contains('\\')
        && !text.contains(':')
        && !text.contains("//")
}

fn check_pattern(text: &str, pattern: &str) -> Result<(), String> {
    if pattern.contains("(?") {
        return if workspace_is_contained(text) {
            Ok(())
        } else {
            Err(format!("path containment refused for {text:?}"))
        };
    }
    let compiled = regex::Regex::new(pattern).map_err(|e| format!("bad frozen pattern: {e}"))?;
    if compiled.is_match(text) {
        Ok(())
    } else {
        Err(format!(
            "{text:?} does not match frozen pattern {pattern:?}"
        ))
    }
}

fn resolve<'a>(schema: &'a Value, root: &'a Value) -> &'a Value {
    let Some(reference) = schema.get("$ref").and_then(Value::as_str) else {
        return schema;
    };
    let Some(pointer) = reference.strip_prefix('#') else {
        panic!("unsupported $ref: {reference}");
    };
    let mut current = root;
    for raw in pointer.split('/').filter(|segment| !segment.is_empty()) {
        let key = raw.replace("~1", "/").replace("~0", "~");
        current = current
            .get(&key)
            .unwrap_or_else(|| panic!("unresolved $ref {reference} at segment {key}"));
    }
    resolve(current, root)
}

/// Validate `instance` against the subset of JSON Schema 2020-12 used by the
/// frozen tool definitions. Returns `Err` for any violated constraint.
pub(crate) fn validate(instance: &Value, schema: &Value, root: &Value) -> Result<(), String> {
    let schema = resolve(schema, root);

    if let Some(types) = schema.get("type") {
        let accepted = match types {
            Value::String(kind) => type_matches(instance, kind),
            Value::Array(kinds) => kinds
                .iter()
                .any(|kind| kind.as_str().is_some_and(|k| type_matches(instance, k))),
            other => panic!("invalid frozen type declaration: {other}"),
        };
        if !accepted {
            return Err(format!("type mismatch: expected {types}, found {instance}"));
        }
    }

    if let Some(expected) = schema.get("const") {
        if instance != expected {
            return Err(format!(
                "const mismatch: expected {expected}, found {instance}"
            ));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(instance) {
            return Err(format!("enum mismatch: {instance} not in {allowed:?}"));
        }
    }

    match instance {
        Value::String(text) => {
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                if text.chars().count() < min as usize {
                    return Err(format!("string shorter than minLength {min}"));
                }
            }
            if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                check_pattern(text, pattern)?;
            }
        }
        Value::Number(number) => {
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64) {
                if number.as_f64().is_some_and(|actual| actual < min) {
                    return Err(format!("number below minimum {min}"));
                }
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64) {
                if number.as_f64().is_some_and(|actual| actual > max) {
                    return Err(format!("number above maximum {max}"));
                }
            }
        }
        Value::Array(items) => {
            if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
                if items.len() < min as usize {
                    return Err(format!("array shorter than minItems {min}"));
                }
            }
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64) {
                if items.len() > max as usize {
                    return Err(format!("array longer than maxItems {max}"));
                }
            }
            if let Some(item_schema) = schema.get("items") {
                for item in items {
                    validate(item, item_schema, root)?;
                }
            }
        }
        Value::Object(map) => {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required {
                    let key = key
                        .as_str()
                        .unwrap_or_else(|| panic!("non-string required key: {key}"));
                    if !map.contains_key(key) {
                        return Err(format!("missing required property {key}"));
                    }
                }
            }
            let properties = schema.get("properties").and_then(Value::as_object);
            let declared = |key: &String| properties.is_some_and(|p| p.contains_key(key));
            if let Some(additional) = schema.get("additionalProperties") {
                match additional {
                    Value::Bool(false) => {
                        for key in map.keys() {
                            if !declared(key) {
                                return Err(format!("additional property {key} is forbidden"));
                            }
                        }
                    }
                    Value::Object(_) => {
                        for (key, value) in map {
                            if !declared(key) {
                                validate(value, additional, root)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(properties) = properties {
                for (key, value) in map {
                    if let Some(property_schema) = properties.get(key) {
                        validate(value, property_schema, root)?;
                    }
                }
            }
        }
        _ => {}
    }

    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        if !any_of
            .iter()
            .any(|candidate| validate(instance, candidate, root).is_ok())
        {
            return Err("no anyOf branch accepted the instance".to_owned());
        }
    }

    Ok(())
}

/// Schema-valid seeded arguments for each frozen tool, used by both the
/// in-process contract tests here and the later process-level MCP probes.
pub(crate) fn seeded_args(tool: &str) -> Value {
    match tool {
        "detect_artifact" | "ingest_artifact" | "validate_artifact" => {
            json!({"artifact": {"dataBase64": "dGVzdC1zdGFjaw==", "adapter": "text-stack"}})
        }
        "inspect_artifact" => json!({"sessionId": "session-1", "includeRaw": false}),
        "create_brief" => {
            json!({"sessionId": "session-1", "budgetTokens": 4000, "llmRerank": false})
        }
        "create_repro" => {
            json!({"sessionId": "session-1", "options": {"maxGeneratedFiles": 8, "ddmin": true, "bisect": false}})
        }
        "verify_repro" => {
            json!({"sessionId": "session-1", "checkCommand": {"runner": "cargo-test", "argv": ["test", "--locked"], "commandProvenance": "template"}, "repeats": 3})
        }
        "gate_session" => json!({"sessionId": "session-1", "profile": "standard"}),
        "run_check" => {
            json!({"sessionId": "session-1", "command": {"runner": "cargo-test", "argv": ["test", "--locked"]}, "commandProvenance": "caller"})
        }
        "get_session" | "session_status" => json!({"sessionId": "session-1"}),
        "list_sessions" => json!({"workspace": "sessions", "limit": 20}),
        "get_span" => json!({"sessionId": "session-1", "spanId": "span-1"}),
        "export_issue" => json!({"sessionId": "session-1", "format": "markdown", "posted": false}),
        "setup_harness" => json!({"harness": "codex", "version": "1.2.3"}),
        "doctor" => json!({"workspace": "sessions"}),
        other => panic!("no seeded args defined for frozen tool {other}"),
    }
}
