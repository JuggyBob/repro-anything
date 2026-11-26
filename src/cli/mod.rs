#![forbid(unsafe_code)]

//! CLI surface for contract 1.1.0 (`contracts/cli-contract.json`,
//! `orchestration/DECISION-004.md` §4).
//!
//! `run(argv)` is the public, side-effect-free library entry point scaffold's
//! binary wires to. It parses with clap 4.6.10, resolves closed configuration,
//! contains every path argument, renders deterministic text/JSON using only
//! canonical statuses, and routes `run`/`verify` through the same provenance-
//! checked security executor used by MCP `run_check`.

pub mod args;
pub mod config;
pub mod dispatch;
pub mod error;
pub mod exec;
pub mod output;
pub mod session;

pub use args::{Command, ConfigAction, OutputFormat, Parsed};
pub use dispatch::{CliContext, run, run_with};
pub use error::CliError;
pub use exec::ExecutionContext;
pub use output::CliOutcome;
