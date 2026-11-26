#![forbid(unsafe_code)]

//! Projection of a Sentry bare event into canonical normalized events.
//!
//! Nested and flat forms are read through one exception view. All emitted
//! strings are already redacted by the security pre-pass; this module applies
//! only the frozen byte/entry budgets and deterministic ordering.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::contracts::{
    digest::ANALYZE_CLOCK,
    model::{NormalizedEvent, ParseWarning},
};

use super::{MAX_COLLECTION_ENTRIES, MAX_EMITTED_VALUE_BYTES, value, warning_limited};

/// Accumulates budget warnings produced while normalizing one event.
#[derive(Default)]
pub struct NormalizeContext {
    pub warnings: Vec<ParseWarning>,
    pub truncated: bool,
}

impl NormalizeContext {
    fn note(&mut self, code: &'static str, message: &'static str, limit: u64) {
        if !self.warnings.iter().any(|warning| warning.code == code) {
            self.warnings.push(warning_limited(code, message, limit));
        }
    }

    fn cap(&mut self, input: &str) -> String {
        if input.len() <= MAX_EMITTED_VALUE_BYTES {
            return input.to_owned();
        }
        let mut end = MAX_EMITTED_VALUE_BYTES;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        self.truncated = true;
        self.note(
            "sentry-value-truncated",
            "A redacted Sentry value exceeded the frozen emitted-byte budget and was truncated.",
            MAX_EMITTED_VALUE_BYTES as u64,
        );
        input[..end].to_owned()
    }
}

/// Normalizes one parsed Sentry event object. Output order is canonical.
pub fn normalize_event(
    map: &Map<String, Value>,
    context: &mut NormalizeContext,
) -> Vec<NormalizedEvent> {
    let (exceptions, exceptions_truncated) = exceptions(map);
    let severity = severity(map, !exceptions.is_empty());
    let common = common_attributes(map, context);
    if exceptions_truncated {
        collection_warning(context);
    }

    let trace_id = extract_id(map, "trace_id", "trace", "trace_id").map(|id| context.cap(&id));
    let span_id = extract_id(map, "span_id", "trace", "span_id").map(|id| context.cap(&id));

    let mut events = Vec::new();

    if exceptions.is_empty() {
        let message = map.get("message").and_then(Value::as_str).or_else(|| {
            map.get("logentry")
                .and_then(|entry| entry.get("message"))
                .and_then(Value::as_str)
        });
        if let Some(message) = message {
            events.push(make_event(
                &severity,
                "message",
                context.cap(message),
                trace_id,
                span_id,
                common,
            ));
        }
    } else {
        for (exception_index, exception) in exceptions.iter().enumerate() {
            if events.len() >= MAX_COLLECTION_ENTRIES {
                event_count_warning(context);
                break;
            }

            let exception_type = value::string_field(exception, "type");
            let exception_value = value::string_field(exception, "value");
            let base = exception_message(&exception_type, &exception_value);

            let mut attributes = common.clone();
            attributes.insert(
                "sentry.exception.index".to_owned(),
                exception_index.to_string(),
            );
            if !exception_type.is_empty() {
                attributes.insert(
                    "sentry.exception.type".to_owned(),
                    context.cap(&exception_type),
                );
            }
            if !exception_value.is_empty() {
                attributes.insert(
                    "sentry.exception.value".to_owned(),
                    context.cap(&exception_value),
                );
            }
            if let Some(mechanism) = exception.get("mechanism").and_then(Value::as_object) {
                for key in ["type", "handled", "description", "data"] {
                    if let Some(field) = mechanism.get(key) {
                        attributes.insert(
                            format!("sentry.exception.mechanism.{key}"),
                            context.cap(&value::render(field)),
                        );
                    }
                }
            }

            events.push(make_event(
                &severity,
                "exception",
                context.cap(&base),
                trace_id.clone(),
                span_id.clone(),
                attributes.clone(),
            ));

            let frames = exception
                .get("stacktrace")
                .and_then(|stacktrace| stacktrace.get("frames"))
                .and_then(Value::as_array);
            if let Some(frames) = frames {
                if frames.len() > MAX_COLLECTION_ENTRIES {
                    collection_warning(context);
                }
                for (frame_index, frame) in frames.iter().take(MAX_COLLECTION_ENTRIES).enumerate() {
                    if events.len() >= MAX_COLLECTION_ENTRIES {
                        event_count_warning(context);
                        break;
                    }
                    let frame_attributes =
                        frame_attributes(&attributes, frame, exception_index, frame_index, context);
                    let filename = value::string_field(frame, "filename");
                    let function = value::string_field(frame, "function");
                    let lineno = value::number_field(frame, "lineno");
                    let source = if filename.is_empty() {
                        "exception".to_owned()
                    } else {
                        context.cap(&filename)
                    };
                    let message = frame_message(&base, &function, lineno.as_deref());
                    events.push(make_event(
                        &severity,
                        &source,
                        context.cap(&message),
                        trace_id.clone(),
                        span_id.clone(),
                        frame_attributes,
                    ));
                }
            }
        }
    }

    events.sort_by_key(event_key);
    events
}

fn frame_attributes(
    exception_attributes: &BTreeMap<String, String>,
    frame: &Value,
    exception_index: usize,
    frame_index: usize,
    context: &mut NormalizeContext,
) -> BTreeMap<String, String> {
    let mut attributes = exception_attributes.clone();
    attributes.insert("sentry.frame.index".to_owned(), frame_index.to_string());
    attributes.insert(
        "sentry.exception.index".to_owned(),
        exception_index.to_string(),
    );
    for key in [
        "filename",
        "function",
        "module",
        "abs_path",
        "context_line",
        "in_app",
        "colno",
    ] {
        if let Some(field) = frame.get(key) {
            attributes.insert(
                format!("sentry.frame.{key}"),
                context.cap(&value::render(field)),
            );
        }
    }
    if let Some(variables) = frame.get("vars").and_then(Value::as_object) {
        insert_group(
            &mut attributes,
            Some(&Value::Object(variables.clone())),
            "sentry.frame.vars",
            context,
        );
    }
    attributes
}

fn make_event(
    severity: &str,
    source: &str,
    message: String,
    trace_id: Option<String>,
    span_id: Option<String>,
    attributes: BTreeMap<String, String>,
) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: severity.to_owned(),
        message,
        source: source.to_owned(),
        trace_id,
        span_id,
        attributes,
    }
}

fn exception_message(exception_type: &str, value: &str) -> String {
    match (exception_type.is_empty(), value.is_empty()) {
        (false, false) => format!("{exception_type}: {value}"),
        (false, true) => exception_type.to_owned(),
        (true, false) => value.to_owned(),
        (true, true) => "sentry exception".to_owned(),
    }
}

fn frame_message(base: &str, function: &str, lineno: Option<&str>) -> String {
    let mut message = base.to_owned();
    match (!function.is_empty(), lineno) {
        (true, Some(line)) => {
            message.push_str(" function ");
            message.push_str(function);
            message.push_str(" at line ");
            message.push_str(line);
        }
        (true, None) => {
            message.push_str(" function ");
            message.push_str(function);
        }
        (false, Some(line)) => {
            message.push_str(" at line ");
            message.push_str(line);
        }
        (false, None) => {}
    }
    message
}

fn severity(map: &Map<String, Value>, has_exception: bool) -> String {
    let raw = map.get("level").and_then(Value::as_str).unwrap_or_default();
    match raw.to_ascii_lowercase().as_str() {
        "fatal" | "critical" | "err" | "error" => "error".to_owned(),
        "warn" | "warning" => "warning".to_owned(),
        "info" => "info".to_owned(),
        "debug" | "trace" => "debug".to_owned(),
        "" if has_exception => "error".to_owned(),
        "" => "info".to_owned(),
        other => other.to_owned(),
    }
}

/// Returns the canonical exception list and whether it was entry-capped.
fn exceptions(map: &Map<String, Value>) -> (Vec<Value>, bool) {
    if let Some(values) = map
        .get("exception")
        .and_then(|exception| exception.get("values"))
        .and_then(Value::as_array)
    {
        return (
            values
                .iter()
                .take(MAX_COLLECTION_ENTRIES)
                .cloned()
                .collect(),
            values.len() > MAX_COLLECTION_ENTRIES,
        );
    }
    if let Some(exception) = map.get("exception").and_then(Value::as_object) {
        return (vec![Value::Object(exception.clone())], false);
    }
    let mut flat = Map::new();
    for key in ["type", "value", "mechanism", "stacktrace"] {
        if let Some(field) = map.get(key) {
            flat.insert(key.to_owned(), field.clone());
        }
    }
    if flat.is_empty() {
        (Vec::new(), false)
    } else {
        (vec![Value::Object(flat)], false)
    }
}

fn common_attributes(
    map: &Map<String, Value>,
    context: &mut NormalizeContext,
) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();

    for key in [
        "event_id",
        "timestamp",
        "platform",
        "environment",
        "level",
        "release",
        "transaction",
        "logger",
        "server_name",
        "message",
    ] {
        if let Some(field) = map.get(key) {
            attributes.insert(format!("sentry.{key}"), context.cap(&value::render(field)));
        }
    }
    if let Some(message) = map.get("logentry").and_then(|entry| entry.get("message")) {
        attributes.insert(
            "sentry.logentry.message".to_owned(),
            context.cap(&value::render(message)),
        );
    }

    insert_group(
        &mut attributes,
        map.get("request"),
        "sentry.request",
        context,
    );
    insert_group(&mut attributes, map.get("user"), "sentry.user", context);
    insert_group(&mut attributes, map.get("tags"), "sentry.tag", context);
    insert_group(
        &mut attributes,
        map.get("modules"),
        "sentry.module",
        context,
    );

    if let Some(contexts) = map.get("contexts").and_then(Value::as_object) {
        let mut names: Vec<&String> = contexts.keys().collect();
        names.sort();
        for name in names.iter().take(MAX_COLLECTION_ENTRIES) {
            match contexts.get(*name) {
                Some(Value::Object(group)) => insert_group(
                    &mut attributes,
                    Some(&Value::Object(group.clone())),
                    &format!("sentry.context.{name}"),
                    context,
                ),
                Some(field) => {
                    attributes.insert(
                        format!("sentry.context.{name}"),
                        context.cap(&value::render(field)),
                    );
                }
                None => {}
            }
        }
        if contexts.len() > MAX_COLLECTION_ENTRIES {
            collection_warning(context);
        }
    }

    if let Some(breadcrumbs) = map.get("breadcrumbs").and_then(Value::as_array) {
        for (index, item) in breadcrumbs.iter().take(MAX_COLLECTION_ENTRIES).enumerate() {
            match item {
                Value::Object(group) => insert_group(
                    &mut attributes,
                    Some(&Value::Object(group.clone())),
                    &format!("sentry.breadcrumb.{index}"),
                    context,
                ),
                field => {
                    attributes.insert(
                        format!("sentry.breadcrumb.{index}"),
                        context.cap(&value::render(field)),
                    );
                }
            }
        }
        if breadcrumbs.len() > MAX_COLLECTION_ENTRIES {
            collection_warning(context);
        }
    }

    attributes
}

fn insert_group(
    attributes: &mut BTreeMap<String, String>,
    field: Option<&Value>,
    prefix: &str,
    context: &mut NormalizeContext,
) {
    let Some(field) = field else { return };
    match field {
        Value::Object(group) => {
            let mut keys: Vec<&String> = group.keys().collect();
            keys.sort();
            for key in keys.iter().take(MAX_COLLECTION_ENTRIES) {
                if let Some(child) = group.get(*key) {
                    attributes.insert(
                        format!("{prefix}.{key}"),
                        context.cap(&value::render(child)),
                    );
                }
            }
            if group.len() > MAX_COLLECTION_ENTRIES {
                collection_warning(context);
            }
        }
        other => {
            attributes.insert(prefix.to_owned(), context.cap(&value::render(other)));
        }
    }
}

fn extract_id(
    map: &Map<String, Value>,
    flat_key: &str,
    context_key: &str,
    nested_key: &str,
) -> Option<String> {
    if let Some(id) = map.get(flat_key).and_then(Value::as_str) {
        return Some(id.to_owned());
    }
    map.get("contexts")
        .and_then(Value::as_object)
        .and_then(|contexts| contexts.get(context_key))
        .and_then(Value::as_object)
        .and_then(|group| group.get(nested_key))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn collection_warning(context: &mut NormalizeContext) {
    context.note(
        "sentry-collection-truncated",
        "A redacted Sentry collection exceeded the frozen entry budget and was truncated.",
        MAX_COLLECTION_ENTRIES as u64,
    );
}

fn event_count_warning(context: &mut NormalizeContext) {
    context.note(
        "sentry-event-count-exceeded",
        "The normalized Sentry event count exceeded the frozen entry budget.",
        MAX_COLLECTION_ENTRIES as u64,
    );
}

/// Length-prefixed canonical ordering key. User data cannot alter field
/// boundaries because every component carries its byte length.
fn event_key(event: &NormalizedEvent) -> String {
    let mut key = String::new();
    push_field(&mut key, &event.source);
    push_field(&mut key, &event.severity);
    push_field(&mut key, &event.message);
    push_field(&mut key, event.trace_id.as_deref().unwrap_or(""));
    push_field(&mut key, event.span_id.as_deref().unwrap_or(""));
    for (name, attribute) in &event.attributes {
        push_field(&mut key, name);
        push_field(&mut key, attribute);
    }
    key
}

fn push_field(key: &mut String, field: &str) {
    key.push_str(&field.len().to_string());
    key.push(':');
    key.push_str(field);
}

#[cfg(test)]
mod tests {
    use super::*;

    const NESTED: &str = r#"{"event_id":"00000000000000000000000000000001","timestamp":"2026-11-25T00:00:00Z","platform":"javascript","level":"error","environment":"fixture","exception":{"values":[{"type":"TypeError","value":"Cannot read properties of undefined (reading 'total')","mechanism":{"type":"generic","handled":false},"stacktrace":{"frames":[{"filename":"synthetic/cart.js","function":"add","lineno":42,"in_app":true},{"filename":"synthetic/render.js","function":"renderCart","lineno":18,"in_app":true}]}}]}}"#;
    const FLAT: &str = r#"{"event_id":"00000000000000000000000000000001","timestamp":"2026-11-25T00:00:00Z","platform":"javascript","level":"error","environment":"fixture","type":"TypeError","value":"Cannot read properties of undefined (reading 'total')","mechanism":{"type":"generic","handled":false},"stacktrace":{"frames":[{"filename":"synthetic/cart.js","function":"add","lineno":42,"in_app":true},{"filename":"synthetic/render.js","function":"renderCart","lineno":18,"in_app":true}]}}"#;

    fn normalize(text: &str) -> Vec<NormalizedEvent> {
        let parsed: Value = serde_json::from_str(text).expect("valid fixture JSON");
        let map = parsed.as_object().expect("object root");
        let mut context = NormalizeContext::default();
        let events = normalize_event(map, &mut context);
        assert!(!context.truncated);
        assert!(context.warnings.is_empty());
        events
    }

    #[test]
    fn nested_and_flat_forms_normalize_identically() {
        assert_eq!(normalize(NESTED), normalize(FLAT));
    }

    #[test]
    fn exceptions_and_frames_are_preserved() {
        let events = normalize(NESTED);
        assert_eq!(events.len(), 3);
        assert!(events.iter().any(|event| {
            event.source == "exception"
                && event
                    .message
                    .starts_with("TypeError: Cannot read properties of undefined")
        }));
        assert!(events.iter().any(|event| {
            event.source == "synthetic/cart.js" && event.message.contains("function add at line 42")
        }));
        assert!(events.iter().any(|event| {
            event.source == "synthetic/render.js"
                && event.message.contains("function renderCart at line 18")
        }));
    }

    #[test]
    fn events_are_in_canonical_order() {
        let events = normalize(NESTED);
        let keys: Vec<String> = events.iter().map(event_key).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }
}
