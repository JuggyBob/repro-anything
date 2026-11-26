#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }
fail() { printf '%s\n' "$1" >&2; exit 2; }

TOOLCHAIN_BIN=$(CDPATH= cd -- "$ROOT/.rustup-home/toolchains/1.88.0-x86_64-pc-windows-msvc/bin" 2>/dev/null && pwd) || blocked 'pinned 1.88.0 toolchain is unavailable'
PATH="$TOOLCHAIN_BIN:$ROOT/.cargo-home/bin:$ROOT/.dev-tool-home/bin:$PATH"
export PATH
command -v cargo >/dev/null 2>&1 || blocked 'cargo is unavailable'
VERSION=$(cargo mutants --version 2>&1)
case "$VERSION" in *27.1.0*) ;; *) blocked "cargo-mutants 27.1.0 is required: $VERSION" ;; esac
git diff --quiet || fail 'working tree must be clean before mutation run'

TARGET='A:\ToolCache\target\repro-anything'
[ -d "$TARGET" ] || fail 'retained CARGO_TARGET_DIR is missing'

TMP=$(mktemp -d "${TMPDIR:-/tmp}/repro-mutants.XXXXXX")
trap 'chmod -R u+w "$TMP" >/dev/null 2>&1; rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/source"
git archive HEAD | tar -x -C "$TMP/source"

# Private, gitignored contract inputs are required by the unmutated baseline.
# Copy them from the Internal workspace into the disposable tree only; they are
# never staged, published, or synced to Release and are removed with $TMP.
mkdir -p "$TMP/source/docs/contracts"
cp "$ROOT/CONTRACTS.md" "$TMP/source/CONTRACTS.md"
cp "$ROOT/docs/contracts/security-policy-contract.md" "$TMP/source/docs/contracts/security-policy-contract.md"

cd "$TMP/source"

CARGO_HOME="$ROOT/.cargo-home" RUSTUP_HOME="$ROOT/.rustup-home" RUSTUP_TOOLCHAIN=1.88.0 \
CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$TARGET" \
    cargo mutants -C --locked --no-shuffle --output "$TMP/mutants.log"
SCORE=$(awk '/killed/ && /%/{gsub(/%/,"",$0); for(i=1;i<=NF;i++) if($i ~ /^[0-9]+(\.[0-9]+)?$/) {v=$i; break}} END{print v+0}' "$TMP/mutants.log")
awk -v score="$SCORE" 'BEGIN{exit(score>=90?0:1)}' || fail "mutation score below 90: $SCORE"
for dir in src/security src/digest src/repro; do
    KILLED=$(awk -v d="$dir" 'index($0,d)>0 && index($0,"killed")>0 {n++} END{print n+0}' "$TMP/mutants.log")
    if [ "$KILLED" -lt 1 ]; then fail "no killed mutants in $dir"; fi
done

cd "$ROOT"
git diff --quiet || fail 'revert proof failed: git diff --quiet'
printf '%s\n' 'mutation_tool=cargo-mutants 27.1.0'
printf 'mutation_score=%s\n' "$SCORE"
printf '%s\n' 'mutation_revert_proof=git diff --quiet'
printf '%s\n' 'mutations=ok'
