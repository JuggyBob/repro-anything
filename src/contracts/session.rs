#![forbid(unsafe_code)]

//! Session and taint state. Taint is not an authorization boundary.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionState {
    pub taint_blocked: bool,
    pub requires_fresh_session: bool,
    /// Always serialized as null; the product never mints or accepts a token.
    pub approval_token: Option<String>,
}

impl SessionState {
    #[must_use]
    pub const fn tainted() -> Self {
        Self {
            taint_blocked: true,
            requires_fresh_session: true,
            approval_token: None,
        }
    }

    /// Reset clears taint only. Execution policy is unchanged.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}
