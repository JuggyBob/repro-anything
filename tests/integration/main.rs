//! W1b independent core test harness.
//!
//! Cargo discovers `tests/<dir>/main.rs`; this target pulls in the unit tests
//! owned by `tests/unit/core/**` and the cross-module integration suites.

#[path = "../unit/core/digest.rs"]
mod digest_unit;
#[path = "../unit/core/registry.rs"]
mod registry;
#[path = "../unit/core/repro.rs"]
mod repro_unit;
#[path = "../unit/core/session.rs"]
mod session_unit;

mod ingest;
mod pipeline;
mod proof;
