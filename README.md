# repro-anything

`repro-anything` is a local-first Rust tool that turns a raw failure artifact into a causal brief, a minimal reproduction, and a proof record. It runs entirely on the local machine: no network calls, no shell interpretation, and no unrestricted file access.

## What it does

- Ingest JSONL agent sessions, GitHub Actions ZIP archives, Sentry event JSON, and plain-text stack traces.
- Produce a bounded brief from the parsed artifact.
- Search for a minimal reproduction using a closed catalogue of runners.
- Emit a proof record that can be re-checked from the CLI or the MCP server.

## Demo

![repro-anything demo](examples/demo.gif)

The animation shows the local workflow detect → brief → verify: a raw failure artifact becomes a bounded brief and then a re-checkable proof record.

## Build and check

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.88.0, minimal profile). Crate versions are exact-pinned in `Cargo.toml` and `Cargo.lock`.

```sh
cargo build --locked --release
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

Set `CARGO_TARGET_DIR` if the default `target/` directory is not writable.

## CLI

Binary: `repro-anything`. Commands: `detect`, `ingest`, `inspect`, `validate`, `brief`, `repro`, `verify`, `gate`, `run`, `mcp`, `setup`, `doctor`, `config`.

Common flags: `--workspace <relative-path>`, `--config <relative-path>`, `--format <text|json>`. Path-valued arguments are contained to the workspace. Exit codes: `0` completed canonical result, `1` canonical `ERROR`, `2` usage/configuration/path/provenance/security refusal or canonical `BLOCKED`, `3` canonical `NEEDS_INPUT`, `4` canonical `UNSUPPORTED`.

## MCP

The `stdio` binary speaks compact newline-delimited JSON-RPC 2.0 on stdout, exposes 16 tools, and supports both protocol eras. Readiness is announced on stderr; stdout carries no non-protocol lines, batch arrays, BOM, or ANSI escapes.

## Limitations

Verdicts use only the canonical vocabulary: `REPRODUCED`, `NOT_REPRODUCED`, `INCONCLUSIVE`, `FIX_PROVEN`, `ERROR`, `BLOCKED`, `NEEDS_INPUT`, `UNSUPPORTED`.

In this harness every executed reproduction currently ends `INCONCLUSIVE`, with four distinct proof `conditions_sha256` values. There is no `REPRODUCED` or `FIX_PROVEN` result because the pinned runner PATH does not expose the `rustc`/`cargo` metadata that `cargo-nextest` needs. No assertion was weakened to obtain this outcome.

This release does not claim a mutation-testing score or gate.

## License

MIT. See `LICENSE`.
