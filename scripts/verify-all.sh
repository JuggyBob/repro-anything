#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
EXPECTED_CONFIG_SHA256=76a40d98f4e086fea1b27533365852bb892c0b70a817401ddf7205f298d36641

fail() {
    printf '%s\n' "$1" >&2
    exit 2
}

for assignment in $(env); do
    name=${assignment%%=*}
    value=${assignment#*=}
    case "$name" in
        CARGO_HOME)
            case "$value" in
                'A:\ToolCache\cargo-home'|'A:\Projects\Active\repro-anything\Internal\.cargo-home') ;;
                *) fail "unapproved CARGO_HOME: $value" ;;
            esac
            ;;
        RUSTUP_HOME)
            [ "$value" = 'A:\ToolCache\rustup-home' ] || fail "unapproved RUSTUP_HOME: $value"
            ;;
        CARGO_TARGET_DIR)
            [ "$value" = 'A:\ToolCache\target\repro-anything' ] || fail "unapproved CARGO_TARGET_DIR: $value"
            ;;
        CARGO_*|RUSTUP_*|RUSTC|RUSTDOC|RUSTFLAGS|RUSTDOCFLAGS|RUSTC_WRAPPER|CC|CXX|CFLAGS|CXXFLAGS|AR|MAKEFLAGS|CMAKE_*|RUSTONIG_*|LIBZ_SYS_*|LIBGIT2_*|GIT2_*)
            fail "unsafe environment variable is set: $name"
            ;;
    esac
done

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_CONFIG_SHA256=$(sha256sum "$ROOT/.cargo/config.toml")
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_CONFIG_SHA256=$(shasum -a 256 "$ROOT/.cargo/config.toml")
else
    fail "sha256sum or shasum is required"
fi
ACTUAL_CONFIG_SHA256=${ACTUAL_CONFIG_SHA256%% *}
if [ "$ACTUAL_CONFIG_SHA256" != "$EXPECTED_CONFIG_SHA256" ]; then
    fail ".cargo/config.toml SHA-256 mismatch"
fi

# Only the three environment keys that build.sh explicitly permits are set
# here. Toolchain, rustflags and offline behaviour are established inside
# build.sh after its deny-by-default guard and by the byte-pinned .cargo/config.toml.
export CARGO_HOME="$ROOT/.cargo-home"
export RUSTUP_HOME="$ROOT/.rustup-home"
export CARGO_TARGET_DIR='A:\ToolCache\target\repro-anything'

"$ROOT/scripts/build.sh"
"$ROOT/scripts/verify-rmcp-hooks.sh"
rustup run 1.88.0 cargo check --all-targets --locked --offline

# Frozen G3/G4 canonical gate sequence; fail fast, no || true, no continue-on-error.
"$ROOT/scripts/verify-stdio.sh"
"$ROOT/scripts/verify-mcp-inspector.sh"
"$ROOT/scripts/verify-pack.sh"
"$ROOT/scripts/verify-internal-hygiene.sh"
"$ROOT/scripts/verify-golden-integrity.sh"
"$ROOT/scripts/score-golden.sh"
# Mutation gate permanently waived by owner DECISION-047; script retained on disk, not invoked.
"$ROOT/scripts/verify-ownership.sh"
"$ROOT/scripts/verify-release-boundary.sh"
"$ROOT/scripts/e2e.sh"
"$ROOT/scripts/docs-validate.sh"
"$ROOT/scripts/check-handoffs.sh"

# Project-local /target/ absence is a separate assertion from target retention.
if [ -e "$ROOT/target" ]; then
    fail "project-local /target/ must be absent; retained target is outside the repository"
fi

if [ ! -d "$CARGO_TARGET_DIR" ]; then
    fail "retained CARGO_TARGET_DIR is missing: $CARGO_TARGET_DIR"
fi

TOTAL_BYTES=$(du -sb "$CARGO_TARGET_DIR" | awk '{print $1}')
ENTRY_COUNT=$(find "$CARGO_TARGET_DIR" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')

printf '%s\n' "retained_target_dir=$CARGO_TARGET_DIR"
printf '%s\n' "retained_target_total_bytes=$TOTAL_BYTES"
printf '%s\n' "retained_target_top_level_entries=$ENTRY_COUNT"
printf '%s\n' 'project_local_target_absent=true'
printf '%s\n' 'target_retention=asserted; no clean or deletion performed'
