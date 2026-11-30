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
- Publication to crates.io as `repro-anything`, with a dormant tag-only workflow prepared to attach prebuilt binaries, SHA-256 checksums and provenance attestation to GitHub Releases.

## [0.1.1] - 2026-11-30

### Added

- GitHub Release assets for Linux (x86_64), macOS (aarch64) and Windows (x86_64): release binaries, per-target `SHA256SUMS-*` files, aggregate `SHA256SUMS.all`, and build provenance attestation.

### Changed

- `github-release` now depends on both `publish` and `build-assets`, so assets are only attached after a successful crates.io publish.
- The crates.io README now includes the agent TIP block and an absolute demo image URL.

[0.1.1]: https://github.com/JuggyBob/repro-anything/releases/tag/v0.1.1
[0.1.0]: https://github.com/JuggyBob/repro-anything/releases/tag/v0.1.0
