#![forbid(unsafe_code)]

//! Deterministic deduplication, pairing, compaction, and normalized-event
//! construction. Emitted values come only from already-redacted content.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::{
    digest::ANALYZE_CLOCK,
    model::{NormalizedEvent, ParseWarning},
};

use super::{
    jsonl_warning,
    record::{Block, Content, Record},
};

type ToolUse = (Option<String>, Option<String>);

/// Builds events in original causal order after identity deduplication and
/// compaction. Returns any warnings raised during deduplication.
pub(crate) fn build_events(records: &[Record]) -> (Vec<NormalizedEvent>, Vec<ParseWarning>) {
    let (unique, warnings) = deduplicate(records);
    let compacted = compaction_targets(&unique);
    let tool_uses = tool_use_index(&unique);

    let mut events = Vec::with_capacity(unique.len());
    for record in unique {
        if is_superseded(record, &compacted) {
            continue;
        }
        match &record.content {
            Content::Blocks(blocks) => {
                for block in blocks {
                    match block.block_type.as_str() {
                        "tool_result" => events.push(tool_result_event(record, block, &tool_uses)),
                        "tool_use" => events.push(tool_use_event(record, block)),
                        "text" => {
                            events.push(text_event(record, block.text.as_deref().unwrap_or("")))
                        }
                        _ => {}
                    }
                }
            }
            Content::Text(text) => events.push(text_event(record, text)),
            Content::None => {}
        }
    }

    (events, warnings)
}

fn deduplicate(records: &[Record]) -> (Vec<&Record>, Vec<ParseWarning>) {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(records.len());
    let mut warnings = Vec::new();
    for record in records {
        if !seen.insert(record.identity.as_str()) {
            warnings.push(jsonl_warning("jsonl-duplicate-event", record.line, None));
            continue;
        }
        unique.push(record);
    }
    (unique, warnings)
}

fn compaction_targets(records: &[&Record]) -> BTreeSet<String> {
    let mut compacted = BTreeSet::new();
    for record in records {
        if record.is_compact_summary {
            if let Some(parent) = &record.parent_id {
                compacted.insert(parent.clone());
            }
        }
    }
    compacted
}

fn is_superseded(record: &Record, compacted: &BTreeSet<String>) -> bool {
    record
        .event_id
        .as_ref()
        .is_some_and(|id| compacted.contains(id))
        || record
            .message_id
            .as_ref()
            .is_some_and(|id| compacted.contains(id))
}

fn tool_use_index(records: &[&Record]) -> BTreeMap<String, ToolUse> {
    let mut index = BTreeMap::new();
    for record in records {
        for block in record.blocks() {
            if block.block_type == "tool_use" {
                if let Some(id) = &block.id {
                    index
                        .entry(id.clone())
                        .or_insert_with(|| (block.name.clone(), block.input.clone()));
                }
            }
        }
    }
    index
}

fn base_event(record: &Record, severity: &str, message: String) -> NormalizedEvent {
    let mut attributes = BTreeMap::new();
    if let Some(id) = &record.event_id {
        attributes.insert("event_id".to_owned(), id.clone());
    }
    if let Some(id) = &record.message_id {
        attributes.insert("message_id".to_owned(), id.clone());
    }
    if let Some(id) = &record.parent_id {
        attributes.insert("parent_id".to_owned(), id.clone());
    }
    if let Some(id) = &record.parent_tool_use_id {
        attributes.insert("parent_tool_use_id".to_owned(), id.clone());
    }
    if let Some(id) = &record.session_id {
        attributes.insert("session_id".to_owned(), id.clone());
    }
    if let Some(id) = &record.span_id {
        attributes.insert("span_id".to_owned(), id.clone());
    }
    if let Some(subtype) = &record.subtype {
        attributes.insert("subtype".to_owned(), subtype.clone());
    }
    attributes.insert("record_type".to_owned(), record.record_type.clone());

    NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: severity.to_owned(),
        message,
        source: record
            .event_id
            .clone()
            .unwrap_or_else(|| record.identity.clone()),
        trace_id: record.trace_id.clone(),
        span_id: record.span_id.clone(),
        attributes,
    }
}

fn text_event(record: &Record, text: &str) -> NormalizedEvent {
    base_event(record, "info", text.to_owned())
}

fn tool_use_event(record: &Record, block: &Block) -> NormalizedEvent {
    let id = block.id.clone().unwrap_or_default();
    let name = block.name.clone().unwrap_or_default();
    let mut message = format!("tool_use name={name}");
    if let Some(input) = &block.input {
        message.push_str(&format!(" input={input}"));
    }

    let mut event = base_event(record, "info", message);
    if !id.is_empty() {
        event.source = id.clone();
        event.attributes.insert("tool_use_id".to_owned(), id);
    }
    if !name.is_empty() {
        event.attributes.insert("tool_name".to_owned(), name);
    }
    event
}

fn tool_result_event(
    record: &Record,
    block: &Block,
    tool_uses: &BTreeMap<String, ToolUse>,
) -> NormalizedEvent {
    let id = block.tool_use_id.clone().unwrap_or_default();
    let is_error = block.is_error;
    let content = block.content.clone().unwrap_or_default();
    let severity = if is_error { "error" } else { "info" };
    let mut message = format!("tool_result is_error={is_error} content={content}");
    let paired = tool_uses.contains_key(&id);
    if let Some((Some(name), _)) = tool_uses.get(&id) {
        message.push_str(&format!(" tool={name}"));
    }

    let mut event = base_event(record, severity, message);
    if !id.is_empty() {
        event.source = id.clone();
        event
            .attributes
            .insert("tool_use_id".to_owned(), id.clone());
    }
    event
        .attributes
        .insert("is_error".to_owned(), is_error.to_string());
    event
        .attributes
        .insert("paired".to_owned(), paired.to_string());
    if let Some((name, input)) = tool_uses.get(&id) {
        if let Some(name) = name {
            event
                .attributes
                .insert("tool_name".to_owned(), name.clone());
        }
        if let Some(input) = input {
            event
                .attributes
                .insert("tool_input".to_owned(), input.clone());
        }
    }
    event
}
