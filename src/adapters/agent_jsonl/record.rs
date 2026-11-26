#![forbid(unsafe_code)]

//! Deterministic extraction of JSONL records from already-redacted text.
//!
//! No artifact string is interpreted as a path, program, environment value,
//! instruction, or command provenance. Only stable identifiers, record types,
//! and redacted textual content are retained.

use serde_json::Value;

use crate::contracts::model::ParseWarning;

use super::jsonl_warning;

/// Frozen per-line byte budget from `contracts/budgets.json`. The ingestion
/// pipeline already truncates oversized lines; this check is fail-closed.
pub(crate) const LINE_BYTES: u64 = 16_384;

/// One `content` block of an assistant or tool message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) block_type: String,
    pub(crate) id: Option<String>,
    pub(crate) tool_use_id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) input: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) content: Option<String>,
    pub(crate) is_error: bool,
}

/// Redacted content payload of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    Text(String),
    Blocks(Vec<Block>),
    None,
}

/// A single uniquely identified session record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) identity: String,
    pub(crate) line: usize,
    pub(crate) event_id: Option<String>,
    pub(crate) message_id: Option<String>,
    pub(crate) parent_id: Option<String>,
    pub(crate) parent_tool_use_id: Option<String>,
    pub(crate) record_type: String,
    pub(crate) subtype: Option<String>,
    pub(crate) is_compact_summary: bool,
    pub(crate) session_id: Option<String>,
    pub(crate) span_id: Option<String>,
    pub(crate) trace_id: Option<String>,
    pub(crate) content: Content,
}

impl Record {
    pub(crate) fn blocks(&self) -> &[Block] {
        match &self.content {
            Content::Blocks(blocks) => blocks,
            Content::Text(_) | Content::None => &[],
        }
    }
}

/// Output of the line pass before deduplication and event construction.
#[derive(Debug, Default)]
pub(crate) struct ParsedRecords {
    pub(crate) records: Vec<Record>,
    pub(crate) warnings: Vec<ParseWarning>,
    pub(crate) truncated: bool,
    pub(crate) invalid_lines: usize,
    pub(crate) missing_identity_lines: usize,
}

/// Reads a non-empty string field without interpreting its value.
pub(crate) fn string_field(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
        _ => None,
    }
}

/// Reads a strict boolean field.
pub(crate) fn bool_field(value: &Value, key: &str) -> bool {
    matches!(value.get(key), Some(Value::Bool(true)))
}

/// Extracts redacted textual content from a JSON value deterministically.
pub(crate) fn text_from(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let mut parts = Vec::new();
            for item in items {
                match item {
                    Value::String(text) => parts.push(text.clone()),
                    Value::Object(_) => {
                        if string_field(item, "type").as_deref() == Some("text") {
                            if let Some(text) = string_field(item, "text") {
                                parts.push(text);
                            }
                        }
                    }
                    Value::Null => {}
                    other => parts.push(other.to_string()),
                }
            }
            parts.join(" ")
        }
        Value::Object(_) => string_field(value, "text").unwrap_or_else(|| value.to_string()),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Frozen identity rule: `event_id`, then `message_id`, then `tool_use.id`.
pub(crate) fn identity(value: &Value) -> Option<String> {
    if let Some(id) = string_field(value, "event_id") {
        return Some(format!("event:{id}"));
    }
    if let Some(id) = string_field(value, "message_id") {
        return Some(format!("message:{id}"));
    }
    if let Some(Value::Array(blocks)) = value.get("content") {
        for block in blocks {
            if string_field(block, "type").as_deref() == Some("tool_use") {
                if let Some(id) = string_field(block, "id") {
                    return Some(format!("tool-use:{id}"));
                }
            }
        }
    }
    None
}

/// Counts JSON-object lines and lines carrying a stable identifier.
pub(crate) fn count_signals(text: &str) -> (usize, usize) {
    let mut objects = 0_usize;
    let mut identifiers = 0_usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !value.is_object() {
            continue;
        }
        objects += 1;
        if identity(&value).is_some() {
            identifiers += 1;
        }
    }
    (objects, identifiers)
}

/// Parses every line independently so one malformed line cannot discard the
/// rest of the session.
pub(crate) fn parse_records(text: &str) -> ParsedRecords {
    let mut output = ParsedRecords::default();
    let maximum = usize::try_from(LINE_BYTES).unwrap_or(usize::MAX);

    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > maximum {
            output.truncated = true;
            output.invalid_lines += 1;
            output.warnings.push(jsonl_warning(
                "jsonl-line-budget-exceeded",
                line_number,
                Some(LINE_BYTES),
            ));
            continue;
        }

        let Ok(value) = serde_json::from_str::<Value>(line) else {
            output.truncated = true;
            output.invalid_lines += 1;
            output
                .warnings
                .push(jsonl_warning("jsonl-invalid-line", line_number, None));
            continue;
        };
        if !value.is_object() {
            output.invalid_lines += 1;
            output
                .warnings
                .push(jsonl_warning("jsonl-non-object-line", line_number, None));
            continue;
        }

        let Some(record_identity) = identity(&value) else {
            output.missing_identity_lines += 1;
            output
                .warnings
                .push(jsonl_warning("jsonl-missing-identity", line_number, None));
            continue;
        };

        output
            .records
            .push(record_from(value, record_identity, line_number));
    }

    output
}

fn record_from(value: Value, identity: String, line: usize) -> Record {
    let record_type = string_field(&value, "type").unwrap_or_else(|| "unknown".to_owned());
    let subtype = string_field(&value, "subtype");
    let is_compact_summary =
        bool_field(&value, "is_compact_summary") || subtype.as_deref() == Some("compact_summary");

    let content = match value.get("content") {
        Some(Value::String(text)) => Content::Text(text.clone()),
        Some(Value::Array(items)) => {
            let mut blocks = Vec::new();
            for item in items {
                if !item.is_object() {
                    continue;
                }
                blocks.push(Block {
                    block_type: string_field(item, "type").unwrap_or_default(),
                    id: string_field(item, "id"),
                    tool_use_id: string_field(item, "tool_use_id"),
                    name: string_field(item, "name"),
                    input: item
                        .get("input")
                        .map(text_from)
                        .filter(|text| !text.is_empty()),
                    text: item
                        .get("text")
                        .map(text_from)
                        .filter(|text| !text.is_empty()),
                    content: item
                        .get("content")
                        .map(text_from)
                        .filter(|text| !text.is_empty()),
                    is_error: bool_field(item, "is_error"),
                });
            }
            Content::Blocks(blocks)
        }
        Some(object @ Value::Object(_)) => Content::Text(text_from(object)),
        _ => Content::None,
    };

    Record {
        identity,
        line,
        event_id: string_field(&value, "event_id"),
        message_id: string_field(&value, "message_id"),
        parent_id: string_field(&value, "parent_id"),
        parent_tool_use_id: string_field(&value, "parent_tool_use_id"),
        record_type,
        subtype,
        is_compact_summary,
        session_id: string_field(&value, "session_id"),
        span_id: string_field(&value, "span_id"),
        trace_id: string_field(&value, "trace_id"),
        content,
    }
}
