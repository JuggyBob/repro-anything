#![forbid(unsafe_code)]

//! Canonical shared types for the fully frozen repro-anything contract 1.0.0.

pub const CONTRACT_VERSION: &str = "1.0.0";

pub mod cli;
pub mod config;
pub mod digest;
pub mod evidence;
pub mod mcp;
pub mod model;
pub mod repro;
pub mod session;
pub mod status;

pub use status::IngestStatus;
