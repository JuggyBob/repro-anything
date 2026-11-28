# Contributing

Thanks for helping improve `repro-anything`.

## Development setup

- Rust 1.88.0 is pinned in `rust-toolchain.toml` with the minimal profile.
- Dependencies are exact-pinned in `Cargo.toml` and resolved from the committed `Cargo.lock`, so use `--locked` when building and testing.

## Before opening a pull request

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

Keep the required GitHub checks clean. Do not weaken or skip tests, and do not
add `#[ignore]`, `continue-on-error` or `|| true` to hide a failure.

## Ground rules

- The crate uses `#![forbid(unsafe_code)]`; do not add `unsafe` code.
- The product makes no network calls. Do not introduce runtime network access in product code.
- Artifacts are untrusted data: never execute their text and never use their paths as commands. Keep path containment, taint detection, the closed runner catalogue and environment sanitization intact.
- Use only the canonical status labels in `contracts/status-vocabulary.json`; do not add ad-hoc user-facing verdict words.
- Report security problems privately as described in `SECURITY.md`. Do not open a public issue for them.

Please use the issue templates for bug reports and feature requests, and the pull
request checklist when proposing a change.
