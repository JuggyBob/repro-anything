# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-28

### Added

- Local-first CLI and stdio MCP server that turn failure artifacts into token-budgeted causal briefs, minimal reproductions and re-checkable proof records.
- Four artifact adapters: `text-stack`, `github-actions-zip`, `sentry-event-json` and `agent-session-jsonl`.
- Deterministic redaction, workspace path containment, taint detection, a closed runner catalogue and a sanitized execution environment.
- Pinned Rust 1.88.0 toolchain, exact-pinned dependencies, a committed `Cargo.lock` and the required CI checks.
- Publication to crates.io as `repro-anything`, with prebuilt release binaries and SHA-256 checksums attached to GitHub Releases.

[0.1.0]: https://github.com/JuggyBob/repro-anything/releases/tag/v0.1.0
