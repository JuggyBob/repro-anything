#![forbid(unsafe_code)]

//! W2b stdio MCP surface for repro-anything (rmcp 3.11.0).
//!
//! This module is owned exclusively by the `mcp-server` role. The architect
//! owns `src/mcp/contracts.rs`; everything here builds on that frozen source.
//!
//! Design constraints, all enforced at runtime before `serve`:
//! - exactly sixteen frozen tools, advertised from `contracts/mcp-tools.json`;
//! - the full tool-definition digest (all annotations included) must match the
//!   embedded manifest digest, otherwise serve is refused;
//! - stdout carries compact JSON-RPC only; readiness is written to stderr;
//! - both protocol eras are supported (`2026-07-28` with mandatory
//!   `server/discover`, and legacy `2025-11-25` with `initialize`);
//! - every tool result carries `structuredContent`, `isError`, and the frozen
//!   `resultType` of `complete`;
//! - four redacted resources and three prompts are advertised; the raw
//!   artifact is never exposed and `posted` is always false.
//!
//! The concrete product engine is injected through [`McpEngine`]. Scaffold
//! wires `pub mod mcp;` into `src/lib.rs` and the `stdio` binary; this role does
//! not edit either file.

pub mod catalog;
pub mod contracts;
pub mod error;
pub mod server;

pub use catalog::{PROMPTS, RESOURCE_TEMPLATES, RESOURCES};
pub use error::{ProductCode, ProductError};
pub use server::{McpEngine, McpServer, serve_stdio};
