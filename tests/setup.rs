#![forbid(unsafe_code)]

//! Independent W3 contract-compliance suite.
//!
//! Cargo auto-discovers this file as the `setup` integration-test root. Every
//! check reads the frozen contract artifacts from the repository and, where
//! applicable, exercises the real product through its stable public API or the
//! compiled CLI binary. There are no ignored tests, no snapshot generation,
//! no retries, and no weakened assertions: any drift fails closed.

mod contract;
mod helpers;
