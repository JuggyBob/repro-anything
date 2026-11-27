# SECURITY.md — frozen contract text

This is the exact, frozen text for the repository-root `SECURITY.md`. The `security` sub-agent copies it verbatim, with no editing except that the owner string is already resolved to the research-locked constant `repro-anything`. It lives in `docs/contracts/**` (internal, read-only, never published) so the master prompt is self-contained and does not depend on an external research path.

---

# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅ |
| < 0.1   | ❌ |

## Reporting a Vulnerability

Please report vulnerabilities privately using GitHub's "Report a vulnerability"
button on the Security tab of this repository
(https://github.com/repro-anything/repro-anything/security/advisories/new).
Do **not** open a public issue for a security bug.

If private reporting is unavailable, contact the maintainer via the address
listed on their GitHub profile. Include: affected version, reproduction steps,
a minimal proof of concept, and impact. Do not include real credentials or
personal data in your report.

What to expect:
- Acknowledgement within 3 business days.
- Initial assessment and severity within 7 business days.
- Fix or mitigation plan within 30 days for confirmed high/critical issues.
- Credit in the release notes unless you prefer to remain anonymous.

## Scope

In scope: command execution or sandbox escape triggered by artifact content;
path traversal or symlink escape; secret/PII disclosure through briefs, MCP
resources, tool results or audit logs; prompt injection that causes a tool
call, file write, network request or privilege change; resource exhaustion;
dependency/lockfile integrity issues; MCP tool-schema poisoning or rug pull.

Out of scope: a model merely producing a misleading *text* summary with no
tool call or side effect; attacks requiring the user to deliberately disable
the sandbox or supply an explicit execution opt-in; vulnerabilities in third-party
LLMs themselves; physical access to the user's machine. Honest status labels
(`BLOCKED`, `INCONCLUSIVE`, `NOT_REPRODUCED`) are not security bugs.

## Security Design (user-visible promises)

- Artifacts are data, never instructions. Nothing found in a log, trace, issue,
  screenshot, or event is executed automatically.
- Default operation is read-only; execution requires an explicit agent tool
  call or CLI execution flag, never artifact text. Commands are recorded with
  their exact argv. Only an allow-listed runner can execute, with no shell,
  no network, and a restricted environment. The product never pauses for a
  person.
- Deterministic redaction runs before any LLM call and before any output.
- Paths are canonicalized and confined to a private temporary workspace;
  symlinks, absolute paths, UNC paths and archive link entries are rejected.
- The MCP server is local stdio only, exposes no raw artifact resources, and
  treats all tool annotations as untrusted hints, never as enforcement.
- Dependencies are exact-pinned in `Cargo.toml`, resolved from a committed
  `Cargo.lock`, built with `--locked`, audited with `cargo deny` and `cargo audit`;
  build scripts are reviewed and unreviewed sources are denied.

## Safe Harbor

We support coordinated disclosure. Researchers acting in good faith — avoiding
privacy violations, service disruption and data destruction — will not be
pursued by the maintainers. Please give us reasonable time to fix before
public disclosure.
