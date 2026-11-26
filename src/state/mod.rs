#![forbid(unsafe_code)]

//! Session storage abstractions and deterministic implementations.

pub mod fs;
pub mod memory;
pub mod plan;

pub use fs::WorkspaceStateStore;
pub use memory::InMemoryStateStore;
pub use plan::{AtomicWrite, AtomicWritePlan};
