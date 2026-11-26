#![forbid(unsafe_code)]

//! Closed configuration schema. Security invariants are not relaxable.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_brief_token_budget")]
    pub brief_token_budget: u32,
    #[serde(default = "default_context_token_budget")]
    pub context_token_budget: u32,
    #[serde(default = "default_redaction")]
    pub redaction: bool,
    #[serde(default = "default_llm_rerank")]
    pub llm_rerank: bool,
}

const fn default_brief_token_budget() -> u32 {
    4000
}

const fn default_context_token_budget() -> u32 {
    8000
}

const fn default_redaction() -> bool {
    true
}

const fn default_llm_rerank() -> bool {
    false
}

impl Default for Config {
    fn default() -> Self {
        Self {
            brief_token_budget: default_brief_token_budget(),
            context_token_budget: default_context_token_budget(),
            redaction: default_redaction(),
            llm_rerank: default_llm_rerank(),
        }
    }
}

impl Config {
    /// Rejects every value that would relax a frozen invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self.brief_token_budget, 1000 | 4000 | 8000)
            && self.context_token_budget == 8000
            && self.redaction
            && !self.llm_rerank
    }
}
