#![forbid(unsafe_code)]

//! Deterministic causal brief generation for redacted normalized events.
//!
//! Analyze paths use the frozen clock only, never wall time, randomness, or
//! network access. Redaction and injection scanning are owned by upstream
//! contracts; this module consumes only their redacted output.

pub mod analyze;
pub mod brief;
pub mod error;
pub mod tokenizer;

pub use brief::{RenderedBrief, build_brief};
pub use error::DigestError;
pub use tokenizer::{count_tokens, source_bytes, source_sha256, source_url, verify_embedded_asset};
