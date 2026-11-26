#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }

FILES=$(git ls-files)
[ -n "$FILES" ] || fail 'tracked file list is empty'

BAD=$(printf '%s\n' "$FILES" | awk '/(^|\/)(AGENTS\.md|CONTRACTS\.md|OWNERS\.md|FINAL_BUILD_PROMPT\.md|docs\/adr\/|docs\/contracts\/|contracts\/holdouts\/|contracts\/receipts\/|contracts\/golden-manifest\.sha256|orchestration\/|handoff\/|reports\/|requests\/|\.opencode\/|opencode\.jsonc|\.repro|\.repro-anything|\.env|security\/gitleaks\.toml|tests\/_audit-report\.md)/ {print}')
[ -z "$BAD" ] || fail "private path is tracked: $BAD"

SECRETS=$(printf '%s\n' "$FILES" | awk '/(sk-|ghp_|AKIA|BEGIN .*PRIVATE KEY)/ {print}')
[ -z "$SECRETS" ] || fail 'secret-shaped tracked filename found'

for required in Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml clippy.toml deny.toml src/lib.rs; do
    if ! printf '%s\n' "$FILES" | grep -Fxq "$required"; then fail "required publishable path is missing: $required"; fi
done

printf 'verify_pack_files=%s\n' "$(printf '%s\n' "$FILES" | wc -l | tr -d ' ')"
printf '%s\n' 'verify_pack_private_paths=excluded'
printf '%s\n' 'verify_pack=ok'
