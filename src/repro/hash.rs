use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::repro::error::ReproError;

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(64);
    for byte in digest.iter() {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

/// Serializes the contract-owned scalar/array/object values used by this module.
/// `serde_json` uses ordered map keys in this build, yielding RFC 8785 ordering for
/// these values (which contain no floating-point numbers).
pub(crate) fn canonical_sha256<T: Serialize>(value: &T) -> Result<String, ReproError> {
    // Serializing through `Value` normalizes object keys through serde_json's
    // ordered map for every nested value used here. These values contain no
    // floating-point numbers, so this matches RFC 8785 key ordering.
    let normalized = serde_json::to_value(value).map_err(|_| ReproError::SerializationFailed)?;
    let bytes = serde_json::to_vec(&normalized).map_err(|_| ReproError::SerializationFailed)?;
    Ok(sha256_hex(&bytes))
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn truncate_utf8(value: &str, maximum_bytes: usize) -> &str {
    if value.len() <= maximum_bytes {
        return value;
    }
    let mut end = maximum_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}
