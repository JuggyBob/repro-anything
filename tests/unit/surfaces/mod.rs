#![forbid(unsafe_code)]

//! Static surface contract suite (CLI, MCP and cross-surface).
//!
//! Cargo discovers this file through a `[[test]]` entry owned by `scaffold`.
//! Process-level probes are added after the CLI/MCP binaries are published;
//! this initial suite never guesses a private implementation API.

mod common;
mod cross;

#[path = "../cli/mod.rs"]
mod cli;
#[path = "../mcp/mod.rs"]
mod mcp;
#[path = "../../mcp-contract/mod.rs"]
mod mcp_contract;
