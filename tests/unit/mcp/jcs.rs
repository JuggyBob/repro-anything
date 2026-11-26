//! Minimal RFC 8785 JCS canonicalizer for the frozen MCP definition array.
//!
//! The frozen contracts contain only strings, integers, booleans, nulls,
//! objects and arrays, so this canonicalizer intentionally implements exactly
//! that subset. Object member names and the outer tool array are ordered by
//! UTF-16 code units; all other arrays preserve their source order.

use serde_json::Value;

/// Compare two keys by their UTF-16 code-unit sequences, as RFC 8785 requires.
fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let mut left = a.encode_utf16();
    let mut right = b.encode_utf16();
    loop {
        match (left.next(), right.next()) {
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(&y);
                }
            }
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn canonical_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn canonical_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // All numbers in the frozen contracts are integers within the
            // exact-integer range; JCS serializes them as plain decimal.
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&format!("{f}"));
            } else {
                panic!("unserializable JCS number: {n}");
            }
        }
        Value::String(s) => canonical_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                canonical_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| utf16_cmp(a.0, b.0));
            out.push('{');
            for (index, (key, val)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                canonical_string(out, key);
                out.push(':');
                canonical_value(out, val);
            }
            out.push('}');
        }
    }
}

/// JCS-serialize the 16 tool definitions after sorting the outer array by the
/// UTF-16 code units of each definition's `name`, exactly as CONTRACTS.md §10
/// and DECISION-022 specify for `manifestDigest`.
pub(crate) fn canonicalize_sorted_tools(tools: &[Value]) -> String {
    let mut sorted: Vec<&Value> = tools.iter().collect();
    sorted.sort_by(|a, b| {
        let an = a
            .get("name")
            .and_then(Value::as_str)
            .expect("frozen tool has a name");
        let bn = b
            .get("name")
            .and_then(Value::as_str)
            .expect("frozen tool has a name");
        utf16_cmp(an, bn)
    });
    let mut out = String::from("[");
    for (index, tool) in sorted.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        canonical_value(&mut out, tool);
    }
    out.push(']');
    out
}
