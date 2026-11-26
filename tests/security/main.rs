#![forbid(unsafe_code)]

// Cargo auto-discovers tests/<name>/main.rs as an integration test target.
// All checks are contract/static checks against frozen artifacts; no product
// API is referenced until security publishes stable public names.
#[path = "../unit/security/mod.rs"]
mod unit_security;
