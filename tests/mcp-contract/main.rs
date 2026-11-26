#![forbid(unsafe_code)]

//! Auto-discovered Cargo integration-test entry for the independent surface
//! suite. The suite root lives in `tests/unit/surfaces/mod.rs` and includes the
//! CLI, MCP, cross-surface and MCP wire-contract static tests by path, so no
//! `[[test]]` entry in the scaffold-owned `Cargo.toml` is required.

#[path = "../unit/surfaces/mod.rs"]
mod surfaces;
