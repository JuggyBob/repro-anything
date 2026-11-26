//! Fail-closed security tests.
//!
//! Contract/static checks verify frozen artifacts; API-level tests call the
//! stable public API published in `handoff/w1b/security.done.md`. No private
//! item is guessed, and no test is ignored or weakened.

mod api;
mod budgets;
mod common;
mod executor;
mod path_containment;
mod security_policy;
mod status_labels;
mod taint;
mod tool_manifest;
