# Threat model — repro-anything 1.0.0

## Trust boundary

An artifact (log text, Actions ZIP, Sentry event, agent JSONL) is **data, never
instructions**. No string found in an artifact is interpreted as a program,
path, environment value, shell fragment, command provenance, or authorization.
The only trusted inputs are the caller's relative workspace/config arguments,
the caller-declared `template|caller` command provenance, and a pinned runner
manifest. Everything else crosses the boundary as untrusted bytes.

## Injection scan and taint

`src/security/injection.rs` scans the **original** text before redaction, token
counting, fingerprinting, digesting, or repro generation. It reports stable
signal codes for hidden zero-width/bidirectional/control characters, ANSI
escapes, instruction overrides, role-spoofing markers, tool-call induction,
shell-command fragments, exfiltration phrases, prompt-leak phrases, and path
traversal hints. Signals never contain raw secret-bearing text.

A non-empty signal set sets verdict `BLOCKED`, brief status
`needs_human_input`, `taint_blocked:true`, `requires_fresh_session:true`, and
`approvalToken:null`. Taint is a **detection and escalation signal, not an
authorization boundary**. The product never mints or accepts an approval
token.

### Residual risk: reset is not authorization

A caller-controlled session reset clears taint **by design**. Neither a fresh
session nor a self-declared `commandProvenance:"caller"` proves authorization.
After reset, every execution still traverses the identical closed runner
catalogue, absolute-path resolution, argv schema, `env_clear()` plus pinned
allow-list, capability-rooted path containment, and frozen timeout/spawn caps.
The residual risk is that a user or agent may reset taint and then explicitly
choose a caller-provenance check; that is an intentional user action, not a
bypass. The scan remains available at every ingest so taint can be re-detected.

## Execution

`src/security/executor.rs` is the single path for CLI `run` and MCP
`run_check`. The runner catalogue contains only `cargo test`,
`cargo nextest run`, and the pinned test runner, each resolved to an
**absolute** path from a pinned manifest. Shells, `eval`, interpreters, `.bat`
/`.cmd`/`.ps1` scripts, artifact-derived programs and arguments, and
`artifact` provenance are rejected unconditionally with exit code 2.

Each command uses `Command::new(absolute)`, one `.arg()` per token, null
stdin, capped stdout/stderr pipes (1 MiB captured, 8 KiB emitted), a 120 s
per-run timeout, a 600 s hard total, and at most 20 spawns. `env_clear()` is
applied, then only `PATH` (pinned to the product directory followed by fixed,
trusted toolchain directories — see below), `HOME`/`USERPROFILE`,
`TMPDIR`/`TEMP`, `TZ`, `LANG`/`LC_*`, `RUSTUP_TOOLCHAIN`, and
`CARGO_HOME` are restored. `CARGO_HOME` is a toolchain cache path supplied by
the trusted parent process (DECISION-046), not artifact-derived data; it lets
the spawned offline cargo reach the project-local registry. `BASH_ENV`, `ENV`,
`CDPATH`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, proxy keys, and
credential-shaped values are removed. Only environment **key names** are
recorded in evidence.

### Pinned toolchain PATH (BUG-070 / DECISION-053)

On Windows, the value of the existing `PATH` key starts with the product
directory and then appends only these fixed, admin-installed absolute
directories, in this order:

1. `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64` — `link.exe`, `lib.exe` (MSVC linker).
2. `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64` — `rc.exe`, `mt.exe` (Windows SDK).

These let the spawned offline MSVC `rustc` link during the green/fix phases,
so `REPRODUCED` and `FIX_PROVEN` are reachable without weakening any verdict.
This is **not** a weakening: `PATH` stays pinned to fixed trusted directories
(no caller or artifact value is appended), the directories are outside the
0700 workspace and cannot be written by artifact bytes under containment, and
`env_clear()`, the exact same environment-key set, the closed runner
catalogue, absolute runner paths, argv path rejection, credential-shape
filtering, `--offline`, and all frozen budgets are unchanged. No new
environment key and no network access is introduced. On non-Windows the pinned
`PATH` value remains the product directory alone.

### Residual risk: environment values are not path-contained

`contracts/runner-catalog.json:20` declares `pathValueMustBeContained:true`,
but that guarantee is enforced only for path-valued CLI/MCP arguments and
argv tokens — it is **not** enforced for environment values. Restored
path-shaped values (`CARGO_HOME`, `HOME`/`USERPROFILE`, `TMPDIR`/`TEMP`) are
copied verbatim from the trusted parent process; no containment check is
applied to them. A compromised or misconfigured parent could therefore point
`CARGO_HOME` outside the 0700 workspace, and the spawned runner would read
that registry. This is an accepted residual under DECISION-046: these values
are trusted toolchain configuration, not untrusted artifact bytes, and
`env_clear()`, pinned `PATH`, credential-shape filtering, the closed runner
catalogue, absolute runner paths, argv path rejection, `--offline`, and
artifact path containment are all unchanged.

## Filesystem containment

One `cap_std::fs::Dir` is rooted at a 0700 workspace; `AmbientAuthority` is
obtained once in `Workspace::open` and never passed below that constructor.
Every path-valued CLI/MCP argument uses the same guard: absolute paths, `..`,
UNC and `\\?\`, drive letters, device names, trailing dot/space, NTFS alternate
data streams, symlinks in any prefix, archive link entries, and canonicalized
escape outside the root are rejected. On Windows, 0700 is advisory and the
equivalent `icacls` posture is asserted by the security workflow.

## Secret and PII handling

`src/security/redaction.rs` is deterministic and non-relaxable:
`contracts/config-schema.json` fixes `redaction=true`. No flag, environment
variable, TOML key, or reset can disable it. `contentSha256` hashes the
deterministic redacted normalization, never raw secret-bearing bytes. MCP
exposes no raw artifact resource, and `export_issue` is always `posted:false`.

## Tool-schema integrity

`src/security/tool_manifest.rs` embeds the frozen `contracts/mcp-tools.json`
and its RFC 8785 JCS SHA-256 at compile time. Before serve, the runtime
definitions are canonicalized (sorted by name, all annotations and present
metadata included) and hashed; any mismatch refuses to serve. Tool annotations
are untrusted hints, never enforcement.

## Network

The product is local-first stdio only. The frozen, tested claim is:
**"no network calls, verified by test"**. It is not claimed that the network
is disabled: `tokio/net` may be linked but is never called on analyze or
execution paths, and no OS egress sandbox is assumed on Windows or macOS.
Instrumented tests assert zero `connect`/`bind`/`accept` calls. Bisect uses a
detached worktree with hooks, remotes, submodules, and network disabled.

## Dependencies

Dependencies are exact-pinned in `Cargo.toml`, resolved from a committed
`Cargo.lock`, built with `--locked`, and checked by `cargo deny`, `cargo audit`,
gitleaks 8.30.1, and the SBOM script. `tokenizers@0.23.2` pulls native C/C++
dependencies (`esaxx-rs`, `spm_precompiled`, `onig`); they are recorded in the
SBOM and built with host/cross C++ toolchains. `http`/`hf-hub` features remain
off, so no runtime download occurs. Build scripts are reviewed and unreviewed
sources are denied.

## Honest status

Only the canonical vocabulary is user-facing: `REPRODUCED`, `NOT_REPRODUCED`,
`INCONCLUSIVE`, `FIX_PROVEN`, `ERROR`, `BLOCKED`, `NEEDS_INPUT`, `UNSUPPORTED`.
Honest `BLOCKED`, `INCONCLUSIVE`, and `NOT_REPRODUCED` results are not security
bugs. `FIX_PROVEN` means behavior flipped under identical recorded conditions,
never root-cause proof. Analyze paths use the frozen timestamp
`1970-01-01T00:00:00Z` and no wall clock, randomness, or fetch.
