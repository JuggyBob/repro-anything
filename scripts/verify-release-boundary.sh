#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }
fail() { printf '%s\n' "$1" >&2; exit 2; }

RELEASE=$(CDPATH= cd -- "$ROOT/../Release" 2>/dev/null && pwd) || fail 'Release directory is missing'
[ -d "$RELEASE/.git" ] || fail 'Release is not a git repository'
if [ -z "$(git -C "$RELEASE" ls-files)" ]; then fail 'Release has no tracked files'; fi
if [ -n "$(git -C "$RELEASE" status --porcelain)" ]; then fail 'Release working tree is not clean'; fi

BAD=$(git -C "$RELEASE" ls-files | awk '/(^|\/)(AGENTS.md|CONTRACTS.md|OWNERS.md|FINAL_BUILD_PROMPT.md|docs\/adr|docs\/contracts|contracts\/holdouts|contracts\/receipts|orchestration|handoff|reports|requests|\.opencode|opencode\.jsonc|\.repro|\.repro-anything|\.env|\.key$|\.p12$|\.pfx$|credentials.*\.json$)/ {print}')
[ -z "$BAD" ] || fail "private path present in Release: $BAD"

NAMES=$(git -C "$RELEASE" ls-files | awk '/(sk-|ghp_|AKIA|BEGIN .*PRIVATE KEY)/ {print}')
[ -z "$NAMES" ] || fail 'secret-shaped filename present in Release'

command -v gitleaks >/dev/null 2>&1 || blocked 'gitleaks is unavailable'
GITLEAKS_VERSION=$(gitleaks version 2>&1)
case "$GITLEAKS_VERSION" in *8.30.1*) ;; *) blocked "gitleaks 8.30.1 is required: $GITLEAKS_VERSION" ;; esac

TMP=$(mktemp -d "${TMPDIR:-/tmp}/repro-release.XXXXXX")
trap 'chmod -R u+w "$TMP" >/dev/null 2>&1; rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/stage"
git -C "$RELEASE" archive HEAD | tar -x -C "$TMP/stage"
gitleaks detect --no-git --source "$TMP/stage" --config "$ROOT/security/gitleaks.toml"
printf '%s\n' 'release_boundary_status=clean'
printf '%s\n' 'release_boundary_private_paths=excluded'
printf '%s\n' 'release_boundary_gitleaks=zero_findings'
printf '%s\n' 'release_boundary=ok'
