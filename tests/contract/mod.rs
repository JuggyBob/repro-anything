#![forbid(unsafe_code)]

//! Independent contract-compliance modules. Each module owns one authority
//! family from `contracts/**` and, where useful, cross-checks the frozen value
//! against the product's published constants and behavior.

mod artifact;
mod budgets_config;
mod cli;
mod digest_repro;
mod evidence_report;
mod manifest;
mod mcp;
mod session_taint;
mod status;
