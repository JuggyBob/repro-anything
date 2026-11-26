#![forbid(unsafe_code)]

//! Integrity guards for the four inputs that must not drift between proof
//! planning and proof recording: artifact bytes, reproduction specification,
//! generated test source, and the immutable execution conditions.
//!
//! All hashing is pure: raw bytes or RFC 8785-ordered canonical JSON only. No
//! clock, randomness, process, or network input is read.

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::contracts::repro::ReproSpec;
use crate::harness::error::{GuardKind, HarnessError};
use crate::repro::proof::ExecutionConditions;

/// Lowercase hex SHA-256 of the exact supplied bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(64);
    for byte in digest.iter() {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

/// True only for a lowercase 64-character hexadecimal SHA-256 value.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Deterministic canonical JSON SHA-256.
///
/// Contract values hashed here contain no floating-point numbers, so
/// serializing through `serde_json::Value` yields RFC 8785 key ordering with
/// no trailing newline.
pub fn canonical_json_sha256<T: Serialize>(value: &T) -> Result<String, HarnessError> {
    let normalized = serde_json::to_value(value).map_err(|_| HarnessError::SerializationFailed)?;
    let bytes = serde_json::to_vec(&normalized).map_err(|_| HarnessError::SerializationFailed)?;
    Ok(sha256_hex(&bytes))
}

fn ensure_expected(expected: &str) -> Result<(), HarnessError> {
    if is_sha256_hex(expected) {
        Ok(())
    } else {
        Err(HarnessError::InvalidSha256(expected.to_owned()))
    }
}

fn compare(guard: GuardKind, expected: &str, actual: String) -> Result<(), HarnessError> {
    if expected == actual {
        Ok(())
    } else {
        Err(HarnessError::HashMismatch {
            guard,
            expected: expected.to_owned(),
            actual,
        })
    }
}

/// Guards the exact artifact bytes handed to the harness.
///
/// This is an integrity guard on received bytes, distinct from the contract's
/// redacted `content_sha256` semantics.
pub fn guard_artifact(bytes: &[u8], expected: &str) -> Result<(), HarnessError> {
    ensure_expected(expected)?;
    compare(GuardKind::Artifact, expected, sha256_hex(bytes))
}

/// Guards the canonical serialization of a reproduction specification.
pub fn guard_repro_spec(spec: &ReproSpec, expected: &str) -> Result<(), HarnessError> {
    ensure_expected(expected)?;
    compare(GuardKind::ReproSpec, expected, canonical_json_sha256(spec)?)
}

/// Guards the generated test source bytes.
pub fn guard_generated_test(content: &str, expected: &str) -> Result<(), HarnessError> {
    ensure_expected(expected)?;
    compare(
        GuardKind::GeneratedTest,
        expected,
        sha256_hex(content.as_bytes()),
    )
}

/// Guards the canonical serialization of the immutable execution conditions.
pub fn guard_conditions(
    conditions: &ExecutionConditions,
    expected: &str,
) -> Result<(), HarnessError> {
    ensure_expected(expected)?;
    compare(
        GuardKind::Conditions,
        expected,
        canonical_json_sha256(conditions)?,
    )
}

/// The four expected hashes, validated together before any proof executes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashGuards {
    pub artifact_sha256: String,
    pub repro_spec_sha256: String,
    pub generated_test_sha256: String,
    pub conditions_sha256: String,
}

impl HashGuards {
    #[must_use]
    pub const fn new(
        artifact_sha256: String,
        repro_spec_sha256: String,
        generated_test_sha256: String,
        conditions_sha256: String,
    ) -> Self {
        Self {
            artifact_sha256,
            repro_spec_sha256,
            generated_test_sha256,
            conditions_sha256,
        }
    }

    /// Validates that every expected hash is well formed.
    pub fn validate(&self) -> Result<(), HarnessError> {
        ensure_expected(&self.artifact_sha256)?;
        ensure_expected(&self.repro_spec_sha256)?;
        ensure_expected(&self.generated_test_sha256)?;
        ensure_expected(&self.conditions_sha256)
    }

    /// Verifies artifact, specification, and generated test salt hashes. The
    /// conditions guard is applied later, once planning produces them.
    pub fn verify_inputs(
        &self,
        artifact_bytes: &[u8],
        spec: &ReproSpec,
        generated_test: &str,
    ) -> Result<(), HarnessError> {
        self.validate()?;
        guard_artifact(artifact_bytes, &self.artifact_sha256)?;
        guard_repro_spec(spec, &self.repro_spec_sha256)?;
        guard_generated_test(generated_test, &self.generated_test_sha256)
    }

    /// Verifies the planned conditions hash equals the recorded expectation.
    pub fn verify_conditions(&self, conditions: &ExecutionConditions) -> Result<(), HarnessError> {
        guard_conditions(conditions, &self.conditions_sha256)
    }

    /// Verifies an already-computed conditions hash value.
    pub fn verify_conditions_value(&self, conditions_sha256: &str) -> Result<(), HarnessError> {
        compare(
            GuardKind::Conditions,
            &self.conditions_sha256,
            conditions_sha256.to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_stable_lowercase_hex() {
        let first = sha256_hex(b"repro-anything");
        let second = sha256_hex(b"repro-anything");
        assert_eq!(first, second);
        assert!(is_sha256_hex(&first));
        assert!(!is_sha256_hex(&first.to_uppercase()));
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn guards_detect_drift() {
        let hash = sha256_hex(b"artifact");
        assert!(guard_artifact(b"artifact", &hash).is_ok());
        assert_eq!(
            guard_artifact(b"drifted", &hash),
            Err(HarnessError::HashMismatch {
                guard: GuardKind::Artifact,
                expected: hash.clone(),
                actual: sha256_hex(b"drifted"),
            })
        );
        assert_eq!(
            guard_artifact(b"artifact", "BAD"),
            Err(HarnessError::InvalidSha256("BAD".to_owned()))
        );
    }
}
