#![forbid(unsafe_code)]

//! Shared, fail-closed helpers for the independent W3 contract-compliance
//! suite. Every frozen contract artifact is read from the repository root so
//! the checks behave identically from any current working directory.

use std::path::PathBuf;

use sha2::{Digest as _, Sha256};

/// Repository root, derived at compile time from the Cargo manifest location.
pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Read a repository-relative UTF-8 file; a missing file is a hard failure.
pub fn read_repo(rel: &str) -> String {
    let path = repo_root().join(rel);
    let display = path.display();
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("fail-closed: unable to read {display}: {err}"))
}

/// Read a repository-relative file as raw bytes (hash checks must see bytes).
pub fn read_bytes(rel: &str) -> Vec<u8> {
    let path = repo_root().join(rel);
    let display = path.display();
    std::fs::read(&path)
        .unwrap_or_else(|err| panic!("fail-closed: unable to read {display}: {err}"))
}

/// Parse a repository-relative JSON document; malformed JSON is a failure.
pub fn json(rel: &str) -> serde_json::Value {
    let text = read_repo(rel);
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("fail-closed: malformed JSON in {rel}: {err}"))
}

/// Return a required object member, failing closed when it is absent.
pub fn field<'a>(value: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("fail-closed: frozen contract is missing member {key:?}"))
}

/// Return a required string array as owned strings.
pub fn string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    field(value, key)
        .as_array()
        .unwrap_or_else(|| panic!("fail-closed: member {key:?} is not an array"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("fail-closed: member {key:?} has a non-string item"))
                .to_owned()
        })
        .collect()
}

/// Assert every needle occurs in the haystack.
pub fn contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "fail-closed: frozen contract is missing required text: {needle:?}"
        );
    }
}

/// Assert no needle occurs in the haystack.
pub fn contains_none(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !haystack.contains(needle),
            "fail-closed: frozen contract contains forbidden text: {needle:?}"
        );
    }
}

/// Count non-overlapping occurrences of a literal.
pub fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Assert a value is a 64-character lowercase hex SHA-256.
pub fn assert_sha256_hex(value: &str) {
    assert_eq!(value.len(), 64, "fail-closed: not a 64-character digest");
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "fail-closed: digest is not lowercase hex"
    );
}

fn utf16_key(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

/// Minimal RFC 8785 JCS serialization. Object keys are sorted by UTF-16 code
/// units; array order is preserved; strings use JSON escaping; all numbers in
/// the frozen contracts are integers and are emitted in canonical decimal form.
pub fn jcs(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_owned(),
        serde_json::Value::Bool(boolean) => boolean.to_string(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => {
            serde_json::to_string(text).expect("serialize frozen string")
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&jcs(item));
            }
            out.push(']');
            out
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_key(|key| utf16_key(key.as_str()));
            let mut out = String::from("{");
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("serialize frozen key"));
                out.push(':');
                out.push_str(&jcs(&map[*key]));
            }
            out.push('}');
            out
        }
    }
}

/// Independently recompute the RFC 8785 JCS SHA-256 full-definition digest of
/// the frozen 16-tool array: the outer array is sorted by UTF-16 code units of
/// `name`, object keys are sorted recursively, annotations are included, and
/// there is no trailing newline before hashing.
pub fn tool_definitions_digest() -> String {
    let document = json("contracts/mcp-tools.json");
    let tools = document
        .as_array()
        .unwrap_or_else(|| panic!("fail-closed: mcp-tools.json is not an array"));
    assert_eq!(tools.len(), 16, "fail-closed: tool array is not 16 entries");
    let mut sorted: Vec<serde_json::Value> = tools.clone();
    sorted.sort_by(|left, right| {
        let left_name = field(left, "name")
            .as_str()
            .expect("frozen tool has a string name");
        let right_name = field(right, "name")
            .as_str()
            .expect("frozen tool has a string name");
        utf16_key(left_name).cmp(&utf16_key(right_name))
    });
    let canonical = jcs(&serde_json::Value::Array(sorted));
    assert!(
        !canonical.ends_with('\n'),
        "fail-closed: JCS added a newline"
    );
    sha256_hex(canonical.as_bytes())
}

/// Recursively collect every value of every `enum` member in a JSON document.
pub fn collect_enum_values(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if key == "enum" {
                    if let Some(items) = child.as_array() {
                        for item in items {
                            if let Some(text) = item.as_str() {
                                out.push(text.to_owned());
                            }
                        }
                    }
                }
                collect_enum_values(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_enum_values(item, out);
            }
        }
        _ => {}
    }
}
