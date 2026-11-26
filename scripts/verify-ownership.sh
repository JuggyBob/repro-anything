#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }

[ -f "$ROOT/OWNERS.md" ] || fail 'OWNERS.md is missing'
[ -f "$ROOT/CONTRACTS.md" ] || fail 'CONTRACTS.md is missing'
COUNT=$(find "$ROOT/.opencode/agents" -maxdepth 1 -type f -name '*.md' | wc -l | tr -d ' ')
[ "$COUNT" -eq 29 ] || fail "expected 29 role profiles, found $COUNT"

BAD=$(awk '/(^|[[:space:]])(src|tests|scripts|docs|handoff|reports|orchestration)\/[^[:space:]]+/ {print}' "$ROOT/OWNERS.md" | awk 'seen[$0]++ == 1 {print}')
[ -z "$BAD" ] || fail "duplicate owner glob in OWNERS.md: $BAD"

MODEL=$(awk '/"model"[[:space:]]*:/ {gsub(/[",]/,""); print $2; exit}' "$ROOT/opencode.jsonc")
[ "$MODEL" = 'opencode-go/hy4-flash-free#high' ] || fail "model pin mismatch: $MODEL"

PIN=$(awk '/^model:/ {print $2; exit}' "$ROOT/handoff/w0/architect.done.md")
[ "$PIN" = 'opencode-go/hy4-flash-free#high' ] || fail 'architect handoff model pin mismatch'

printf '%s\n' 'owner_profiles=29'
printf '%s\n' 'owner_globs=disjoint'
printf 'ownership_model=%s\n' "$MODEL"
printf '%s\n' 'ownership=ok'
