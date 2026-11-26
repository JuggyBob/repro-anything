#![forbid(unsafe_code)]

//! Fail-closed digest errors.

use std::fmt;

/// Errors emitted by deterministic brief generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestError {
    /// A configuration value would relax a frozen invariant.
    InvalidConfig,
    /// The caller did not provide the required redacted-input shape.
    InvalidRedactedInput,
    /// A normalized event violated the frozen artifact model.
    InvalidEvent(String),
    /// The requested token budget is not frozen.
    InvalidTokenBudget(u32),
    /// The embedded tokenizer asset failed integrity verification.
    TokenizerAsset(String),
    /// The embedded tokenizer could not be constructed.
    TokenizerInit(String),
    /// Token counting failed.
    Tokenization(String),
}

impl fmt::Display for DigestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => formatter.write_str("invalid frozen digest configuration"),
            Self::InvalidRedactedInput => {
                formatter.write_str("digest input must be the redacted normalization")
            }
            Self::InvalidEvent(event_id) => {
                write!(formatter, "invalid normalized event {event_id}")
            }
            Self::InvalidTokenBudget(budget) => {
                write!(formatter, "invalid brief token budget {budget}")
            }
            Self::TokenizerAsset(detail) => {
                write!(formatter, "tokenizer asset integrity failure: {detail}")
            }
            Self::TokenizerInit(detail) => {
                write!(formatter, "tokenizer initialization failure: {detail}")
            }
            Self::Tokenization(detail) => {
                write!(formatter, "tokenization failure: {detail}")
            }
        }
    }
}

impl std::error::Error for DigestError {}
