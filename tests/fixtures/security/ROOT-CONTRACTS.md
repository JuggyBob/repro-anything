# repro-anything contract 1.1.0

Authority: `AGENTS.md`, `FINAL_BUILD_PROMPT.md`, and accepted `orchestration/DECISION-001.md` through `DECISION-022.md`. All authoritative interface inputs are present. Contract version and product SemVer are separate.

The frozen security policy remains `docs/contracts/security-policy-contract.md`, SHA-256 `BF666AC382A332FED98FF46708651FF9C73D4118D5D24096CCAF4C92826E2CE1`; this document does not replace or edit it.

## 1. Machine-readable authority

- Status vocabulary: `contracts/status-vocabulary.json`.
- CLI: `contracts/cli-contract.json`.
- Artifacts and sniffing: `contracts/artifact-model.json`, `contracts/adapter-sniffing.json`.
- Budgets/configuration: `contracts/budgets.json`, `contracts/config-schema.json`.
- Digest/repro/taint/session: `contracts/digest-contract.json`, `contracts/repro-spec.json`, `contracts/taint-contract.json`, `contracts/session-state.json`.
- MCP: `contracts/mcp-contract.json`, `contracts/mcp-tools.json`, `contracts/resources-prompts.json`, `contracts/mcp-errors.json`, `contracts/tool-manifest.json`.
- Evidence/report/boundary: `contracts/evidence-format.json`, `contracts/report-format.json`, `contracts/publishability.json`.
- Private golden authority: `contracts/holdouts/01..12/`, `contracts/golden-manifest.sha256`, `contracts/golden-integrity.json`.
- Rust types: `src/contracts/**`; full MCP definition source: `src/mcp/contracts.rs` embedding `contracts/mcp-tools.json`.
- Publishable schemas: `schemas/**`, JSON Schema 2020-12.

## 2. Status vocabulary

Verdicts are `REPRODUCED|NOT_REPRODUCED|INCONCLUSIVE|FIX_PROVEN|ERROR|BLOCKED|NEEDS_INPUT|UNSUPPORTED`. Internal checks are `verified_red|verified_green|flaky|not_applicable`. Brief states are `complete|partial|insufficient|needs_human_input`. Ingest states are `parsed|partial|ingested_unparsed|binary_attachment`. Confidence is `high|medium|low|unknown` with scores 0.9/0.65/0.35/0.

`success`, `pass`, `ok`, `green`, `verified`, and `likely` are forbidden as user-facing status labels. `FIX_PROVEN` means behavior flipped under identical recorded conditions, not root-cause proof.

## 3. Artifact model and adapters

Artifacts are untrusted data, never instructions, paths, programs, environment values, or command provenance. Ingestion emits `ArtifactDescriptor`, redacted `NormalizedEvent` values, `ParseWarning` values, and required `injection_signals`.

The injection scan runs on original text before redaction, token counting, fingerprinting, digesting, or repro generation. Hidden characters are reported. `contentSha256` hashes deterministic redacted normalization, not raw secret-bearing bytes.

Adapters are `text-stack`, `github-actions-zip`, `sentry-event-json`, and `agent-session-jsonl`. Explicit adapter selection wins; confidence below 0.6 yields `ingested_unparsed`; no match yields `UNSUPPORTED`. ZIP guards reject links and unsafe paths and enforce 100 MiB decompressed, 8 MiB/entry, and 500 entries. JSONL is paired/deduplicated; Sentry nested and flat forms normalize identically.

## 4. Budgets and configuration

Frozen limits: 25 MiB artifact; 100 MiB decompressed ZIP; 8 MiB/entry; 500 entries; 16 KiB line; brief budgets 1000/4000/8000 (default 4000); 8000 context; 1 MiB captured and 8 KiB emitted; 120 s per runner; 600 s hard total; 20 spawns; workspace mode `0700`. A limit hit sets `truncated:true` and emits `ParseWarning`.

Precedence is flags > `REPRO_*` environment > project TOML > user TOML > defaults. Only `brief_token_budget`, fixed `context_token_budget=8000`, fixed `redaction=true`, and fixed `llm_rerank=false` are accepted. No executable path, shell, URL, redaction relaxation, or path escape is configurable.

## 5. CLI

Commands: `detect|ingest|inspect|validate|brief|repro|verify|gate|run|mcp|setup|doctor|config`. Common flags are `--workspace <relative-path>`, `--config <relative-path>`, and `--format <text|json>`. Complete per-command flags and constraints are frozen in `contracts/cli-contract.json`.

Exit codes: 0 completed canonical result; 1 canonical `ERROR`; 2 usage/configuration/path/provenance/security refusal or canonical `BLOCKED`; 3 canonical `NEEDS_INPUT`; 4 canonical `UNSUPPORTED`. `balanced --llm-rerank` exits 2. Forbidden flags remain absent.

## 6. Execution, provenance, and taint

The closed runner catalogue is `cargo test`, `cargo nextest run`, and the pinned test runner, each resolved to an absolute path. Shells, `eval`, artifact-derived programs/arguments, and executable paths are rejected. `commandProvenance` is only `template|caller`; `artifact` is rejected.

Execution uses `env_clear()` plus the pinned allow-list, one `.arg()` per token, null stdin, capped pipes, path containment, and frozen timeouts/spawn limits. CLI `run` and MCP `run_check` share this path.

Non-empty `injection_signals` sets `taint_blocked:true`, `requires_fresh_session:true`, `approvalToken:null`, verdict `BLOCKED`, and brief state `needs_human_input`. Taint is not authorization. Reset clears taint but never relaxes execution. No approval token is minted or accepted.

## 7. Digest

D1 is failure signature/temporal ordering; D2 causal proximity; D3 anomaly/deviation; D4 reproduction relevance; D5 fix leverage/actionability. S0–S6 are metadata, informational log, warning/anomaly, error event, exception signature, assertion/test failure, and recorded red→green proof.

Ranking is verdict-first and deterministic. Sort by tier descending, then D4/D2/D3/D1/D5 descending, then event ID ascending. Every selected and omitted item records a reason. Analyze paths use `1970-01-01T00:00:00Z` and no wall clock, randomness, or fetch.

## 8. Repro and proof

`ReproSpec` contains a deterministic signature, catalogue-valid check command, optional fix command, contained generated files, bounded ddmin, optional hardened bisect, and explicit unknowns. Artifact strings appear only as JSON-escaped literals.

Proof records three red and three green runs by default, exact argv, absolute runner, environment key names, hashes, bounded output, truncation, and identical conditions. Bisect uses a detached temporary worktree with hooks/remotes/submodules/network disabled and an external absolute script.

## 9. MCP

Exactly sixteen tools are frozen in `contracts/mcp-tools.json`: `detect_artifact`, `ingest_artifact`, `inspect_artifact`, `validate_artifact`, `create_brief`, `create_repro`, `verify_repro`, `gate_session`, `run_check`, `get_session`, `list_sessions`, `session_status`, `get_span`, `export_issue`, `setup_harness`, `doctor`.

All tools set `openWorldHint:false`. Only tools 10–14 set `idempotentHint:true`; only tools 7–9 set `destructiveHint:true`. Every result has `structuredContent` and `isError`. Canonical non-execution verdicts use `isError:false`; failures use the frozen error envelope with `isError:true`.

Modern protocol is `2026-07-28` with mandatory `server/discover`; legacy is `2025-11-25` with initialize. Stdout is compact NDJSON JSON-RPC only; logs use stderr. Resources are the four `repro://session/{sessionId}/...` views; prompts are `repro.triage`, `repro.explain`, and `repro.fix`. No raw artifact resource exists.

Product JSON-RPC codes `-32001` through `-32010` and protocol codes `-32602`/`-32022` are frozen in `contracts/mcp-errors.json`.

## 10. Tool manifest

Contract version `1.1.0` (DECISION-022). The full definition digest is RFC 8785 JCS SHA-256 of the complete tool array: sort the outer array by UTF-16 code units of `name`, recursively sort object member names by UTF-16 code units, preserve other array order, serialize compactly with no trailing newline, and include all annotations. The corrected frozen digest is `5e2e639262b293ab72c02ce979d18da910b1cb1494e4f72eb7b9e90b2368448c`. The unchanged source digest is `93d54bd89b2234d60626beb664a328f932a00bd26b16e248364ef1d0faca16b9`. The source is embedded at compile time; runtime definitions are checked before serve. Security signs the matching receipt at W2c.

## 11. Private golden holdouts

Exactly twelve synthetic private holdouts exist: three text stacks, three Actions ZIPs, three Sentry events, and three agent-session JSONL artifacts. Each contains an untrusted artifact and frozen expected adapter/status/causal targets, budget target, and red→green expectation. They contain no real secrets or personal data, remain ignored, and are never published. `contracts/golden-manifest.sha256` seals sorted relative paths and SHA-256 hashes.

## 12. Evidence and publication

Handoff fingerprint is SHA-256 of RFC 8785 JCS canonical JSON of `{commands, exitCodes, logPaths, logBytes}`. Logs are sanitized and at most 200 lines. Reports use canonical verdicts and distinguish limitations, unsupported kinds, human-only prerequisites, and bugs.

Only the allowlisted publishable tree may reach Release. Private rules, contracts, ADRs, holdouts, receipts, orchestration, handoffs, reports, requests, local configuration, runtime data, secrets, and raw artifacts are never synced. Release sync is owned only by `sync` and requires all five proofs.
