# DECISION-015 — JCS fingerprint canonicalization clarification

Date: 2026-11-25
Status: ACCEPTED
Contract version: `1.0.0`
Authority: orchestrator clarification requested by fresh W1a final-reviewer

## Context

DECISION-011 §2 states that evidence fingerprints use RFC 8785 JCS canonical JSON, which sorts object keys by UTF-16 code units. Its illustrative object listed `logPaths` before `logBytes`, contradicting the normative sentence. Three W1a handoffs used the illustrative insertion order (`logPaths` then `logBytes`), while `digest-core` used the JCS order (`logBytes` then `logPaths`).

## Decision

1. RFC 8785 JCS is normative. The canonical object key order is: `commands`, `exitCodes`, `logBytes`, `logPaths`.
2. The illustrative object in DECISION-011 is corrected accordingly and is non-normative in all cases.
3. W0 handoffs that were independently recomputed in JCS order remain valid and are grandfathered.
4. `digest-core` W1a is JCS-conformant and unchanged.
5. `adapter-registry`, `repro-engine`, and `pipeline-core` W1a handoffs/receipts must recompute and relabel their fingerprints using JCS order, without changing commands, exit codes, logs, log bytes, or evidence semantics.
6. `scripts/check-handoffs.sh` must implement this exact JCS order and reject insertion-order fingerprints.
7. No status may be relabeled merely to clear a gate; the three owners must recompute honestly and the independent reviewer must rerun.

## Consequences

G1a remains BLOCKED until the corrected fingerprints, the complete handoff validator, and an independent reviewer rerun with read-only shell verification are recorded.
