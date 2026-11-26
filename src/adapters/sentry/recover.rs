#![forbid(unsafe_code)]

//! Conservative recovery of a redacted partial exception signature from an
//! incomplete JSON object. This is a lexical reader over already-redacted
//! text: it never parses programs, resolves paths, or performs a second scan.

use std::collections::BTreeMap;

use crate::contracts::{digest::ANALYZE_CLOCK, model::NormalizedEvent};

use super::MAX_EMITTED_VALUE_BYTES;

#[derive(Default)]
struct Partial {
    event_id: Option<String>,
    exception_type: Option<String>,
    exception_value: Option<String>,
}

/// Recovers one deterministic exception event from an incomplete JSON object,
/// or `None` when no exception signature is present.
pub fn recover_partial_event(text: &str) -> Option<NormalizedEvent> {
    let partial = scan_partial(text);
    let message = match (&partial.exception_type, &partial.exception_value) {
        (Some(exception_type), Some(value)) => format!("{exception_type}: {value}"),
        (Some(exception_type), None) => exception_type.clone(),
        (None, Some(value)) => value.clone(),
        (None, None) => return None,
    };

    let mut attributes = BTreeMap::new();
    attributes.insert("sentry.recovery".to_owned(), "partial".to_owned());
    if let Some(event_id) = partial.event_id {
        attributes.insert("sentry.event_id".to_owned(), cap(event_id));
    }
    if let Some(exception_type) = partial.exception_type {
        attributes.insert("sentry.exception.type".to_owned(), cap(exception_type));
    }
    if let Some(exception_value) = partial.exception_value {
        attributes.insert("sentry.exception.value".to_owned(), cap(exception_value));
    }

    Some(NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: "error".to_owned(),
        message: cap(message),
        source: "exception".to_owned(),
        trace_id: None,
        span_id: None,
        attributes,
    })
}

fn cap(input: String) -> String {
    if input.len() <= MAX_EMITTED_VALUE_BYTES {
        return input;
    }
    let mut end = MAX_EMITTED_VALUE_BYTES;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn scan_partial(text: &str) -> Partial {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut found = Partial::default();

    while index < bytes.len() {
        if bytes[index] == b'"' {
            if let Some((key, after_key, terminated)) = read_json_string(bytes, index) {
                index = after_key;
                if !terminated {
                    break;
                }
                let mut cursor = skip_whitespace(bytes, index);
                if bytes.get(cursor) == Some(&b':') {
                    cursor = skip_whitespace(bytes, cursor + 1);
                    if bytes.get(cursor) == Some(&b'"') {
                        if let Some((value, after_value, _)) = read_json_string(bytes, cursor) {
                            match key.as_str() {
                                "event_id" if found.event_id.is_none() => {
                                    found.event_id = Some(value);
                                }
                                "type" if found.exception_type.is_none() => {
                                    found.exception_type = Some(value);
                                }
                                "value" if found.exception_value.is_none() => {
                                    found.exception_value = Some(value);
                                }
                                _ => {}
                            }
                            index = after_value;
                            continue;
                        }
                    }
                }
                continue;
            }
        }
        index += 1;
    }

    found
}

fn skip_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\r' | b'\n') {
        index += 1;
    }
    index
}

/// Reads a JSON string literal. The boolean is false when the string was cut
/// off at end of input; an unterminated value is still useful for recovery.
fn read_json_string(bytes: &[u8], start: usize) -> Option<(String, usize, bool)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    let mut output = String::new();

    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Some((output, index + 1, true)),
            b'\\' => {
                index += 1;
                let escaped = *bytes.get(index)?;
                match escaped {
                    b'"' => output.push('"'),
                    b'\\' => output.push('\\'),
                    b'/' => output.push('/'),
                    b'b' => output.push('\u{0008}'),
                    b'f' => output.push('\u{000C}'),
                    b'n' => output.push('\n'),
                    b'r' => output.push('\r'),
                    b't' => output.push('\t'),
                    b'u' => {
                        let digits = bytes.get(index + 1..index + 5)?;
                        let hex = std::str::from_utf8(digits).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        output.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        index += 4;
                    }
                    _ => return None,
                }
                index += 1;
            }
            byte if byte < 0x80 => {
                output.push(byte as char);
                index += 1;
            }
            _ => {
                let remainder = std::str::from_utf8(&bytes[index..]).ok()?;
                let character = remainder.chars().next()?;
                output.push(character);
                index += character.len_utf8();
            }
        }
    }

    // An unterminated value ends at EOF; drop a trailing line terminator that
    // belongs to the artifact file rather than to the recovered signature.
    let trimmed = output.trim_end_matches(['\r', '\n']).to_owned();
    Some((trimmed, index, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_truncated_exception_signature() {
        let text = r#"{"event_id":"00000000000000000000000000000003","exception":{"values":[{"type":"RangeError","value":"synthetic truncat"#;
        let event = recover_partial_event(text).expect("partial event");
        assert_eq!(event.source, "exception");
        assert_eq!(event.severity, "error");
        assert_eq!(event.message, "RangeError: synthetic truncat");
        assert_eq!(
            event.attributes.get("sentry.event_id").map(String::as_str),
            Some("00000000000000000000000000000003")
        );
        assert_eq!(
            event.attributes.get("sentry.recovery").map(String::as_str),
            Some("partial")
        );
    }

    #[test]
    fn no_signature_returns_none() {
        assert!(recover_partial_event(r#"{"event_id":"abc","level":"info""#).is_none());
    }
}
