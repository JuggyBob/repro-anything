#![forbid(unsafe_code)]

//! Frozen MCP error surface.
//!
//! Protocol-defined codes stay at `-32602` (invalid params) and `-32022`.
//! Product codes `-32001..=-32010` are recorded exactly as observed; they are
//! never relabelled as protocol codes and never carry sensitive detail.

use std::borrow::Cow;

use rmcp::model::{ErrorCode, ErrorData};
use serde_json::{Value, json};

/// Protocol code for invalid params (fixed by the specification).
pub const INVALID_PARAMS: i32 = -32602;
/// Specification-fixed protocol code retained for the modern era.
pub const SPEC_FIXED_PROTOCOL: i32 = -32022;

/// Artifact/decompression/line/output budget exceeded; truncation metadata is
/// required in `details` whenever this code is emitted.
pub const BUDGET_EXCEEDED: i32 = -32001;
/// Unsupported artifact kind.
pub const UNSUPPORTED_ARTIFACT: i32 = -32002;
/// Taint-blocked execution or escalation-required state.
pub const TAINT_BLOCKED: i32 = -32003;
/// Path containment, symlink, or archive-link violation.
pub const PATH_VIOLATION: i32 = -32004;
/// Runner, argv, environment, or provenance rejection.
pub const RUNNER_REJECTED: i32 = -32005;
/// Session or span not found.
pub const NOT_FOUND: i32 = -32006;
/// Session state conflict.
pub const STATE_CONFLICT: i32 = -32007;
/// Execution or hard-total timeout.
pub const TIMEOUT: i32 = -32008;
/// Invalid configuration or usage.
pub const INVALID_USAGE: i32 = -32009;
/// Internal error without sensitive detail.
pub const INTERNAL: i32 = -32010;

/// All frozen product codes in ascending declaration order.
pub const PRODUCT_CODES: [i32; 10] = [
    BUDGET_EXCEEDED,
    UNSUPPORTED_ARTIFACT,
    TAINT_BLOCKED,
    PATH_VIOLATION,
    RUNNER_REJECTED,
    NOT_FOUND,
    STATE_CONFLICT,
    TIMEOUT,
    INVALID_USAGE,
    INTERNAL,
];

/// Named view over the frozen product-code set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductCode {
    BudgetExceeded,
    UnsupportedArtifact,
    TaintBlocked,
    PathViolation,
    RunnerRejected,
    NotFound,
    StateConflict,
    Timeout,
    InvalidUsage,
    Internal,
}

impl ProductCode {
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::BudgetExceeded => BUDGET_EXCEEDED,
            Self::UnsupportedArtifact => UNSUPPORTED_ARTIFACT,
            Self::TaintBlocked => TAINT_BLOCKED,
            Self::PathViolation => PATH_VIOLATION,
            Self::RunnerRejected => RUNNER_REJECTED,
            Self::NotFound => NOT_FOUND,
            Self::StateConflict => STATE_CONFLICT,
            Self::Timeout => TIMEOUT,
            Self::InvalidUsage => INVALID_USAGE,
            Self::Internal => INTERNAL,
        }
    }
}

/// Frozen error envelope: `code`, `message`, `retryable`, `details`.
#[derive(Clone, Debug, PartialEq)]
pub struct ProductError {
    pub code: i32,
    pub message: String,
    pub retryable: bool,
    pub details: Value,
}

impl ProductError {
    pub fn new(code: i32, message: impl Into<String>, retryable: bool, details: Value) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
            details,
        }
    }

    pub fn from_code(
        code: ProductCode,
        message: impl Into<String>,
        retryable: bool,
        details: Value,
    ) -> Self {
        Self::new(code.code(), message, retryable, details)
    }

    /// The canonical JSON envelope embedded in `structuredContent` when a
    /// tool ran but produced a failure (`isError: true`).
    #[must_use]
    pub fn envelope(&self) -> Value {
        json!({
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "details": self.details,
        })
    }

    /// Convert to a JSON-RPC error when the request itself is unroutable.
    #[must_use]
    pub fn into_mcp_error(self) -> ErrorData {
        let envelope = self.envelope();
        ErrorData::new(
            ErrorCode(self.code),
            Cow::Owned(self.message),
            Some(envelope),
        )
    }

    /// Invalid-params protocol error (unknown tool or malformed arguments).
    pub fn invalid_params(message: impl Into<String>) -> ErrorData {
        ErrorData::new(
            ErrorCode(INVALID_PARAMS),
            Cow::Owned(message.into()),
            Some(json!({"code": INVALID_PARAMS})),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_codes_are_frozen() {
        assert_eq!(PRODUCT_CODES.len(), 10);
        assert_eq!(PRODUCT_CODES[0], -32001);
        assert_eq!(PRODUCT_CODES[9], -32010);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(SPEC_FIXED_PROTOCOL, -32022);
    }

    #[test]
    fn envelope_has_exact_four_keys() {
        let err = ProductError::new(
            BUDGET_EXCEEDED,
            "budget exceeded",
            false,
            json!({"truncated": true}),
        );
        let value = err.envelope();
        let object = value.as_object().expect("envelope is an object");
        assert_eq!(object.len(), 4);
        assert_eq!(object["code"], json!(-32001));
        assert_eq!(object["retryable"], json!(false));
    }
}
