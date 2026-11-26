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
                'A:\ToolCache\cargo-home'|'A:\Projects\Active\repro-anything\Internal\.cargo-home'|"$ROOT/.cargo-home") ;;
                *) fail "unapproved CARGO_HOME: $value" ;;
            esac
            ;;
        RUSTUP_HOME)
            case "$value" in
                'A:\ToolCache\rustup-home'|'A:\Projects\Active\repro-anything\Internal\.rustup-home'|"$ROOT/.rustup-home") ;;
                *) fail "unapproved RUSTUP_HOME: $value" ;;
            esac
            ;;
        CARGO_TARGET_DIR)
            [ "$value" = 'A:\ToolCache\target\repro-anything' ] || fail "unapproved CARGO_TARGET_DIR: $value"
            ;;
        CARGO_*|RUSTUP_*|RUSTC|RUSTDOC|RUSTFLAGS|RUSTDOCFLAGS|RUSTC_WRAPPER|CC|CXX|CFLAGS|CXXFLAGS|AR|MAKEFLAGS|CMAKE_*|RUSTONIG_*|LIBZ_SYS_*|LIBGIT2_*|GIT2_*)
            fail "unsafe environment variable is set: $name"
            ;;
    esac
done

if [ "$#" -ne 0 ]; then
    fail "usage: scripts/build.sh"
fi

if [ ! -f "$ROOT/Cargo.lock" ]; then
    fail "Cargo.lock is required"
fi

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

ANCESTOR=$(dirname -- "$ROOT")
while [ "$ANCESTOR" != / ] && [ -n "$ANCESTOR" ]; do
    if [ -f "$ANCESTOR/.cargo/config" ] || [ -f "$ANCESTOR/.cargo/config.toml" ]; then
        fail "ancestor Cargo configuration found at $ANCESTOR"
    fi
    NEXT_ANCESTOR=$(dirname -- "$ANCESTOR")
    if [ "$NEXT_ANCESTOR" = "$ANCESTOR" ]; then
        break
    fi
    ANCESTOR=$NEXT_ANCESTOR
done

if [ -f "$ROOT/.cargo-home/config" ] || [ -f "$ROOT/.cargo-home/config.toml" ]; then
    fail "isolated CARGO_HOME must not contain Cargo configuration"
fi

# Preserve an explicitly supplied, guard-approved CARGO_HOME/RUSTUP_HOME so a
# clean copy can reuse the pinned Internal caches and toolchain.
if [ -z "${CARGO_HOME-}" ]; then export CARGO_HOME="$ROOT/.cargo-home"; fi
if [ -z "${RUSTUP_HOME-}" ]; then export RUSTUP_HOME="$ROOT/.rustup-home"; fi
export RUSTUP_TOOLCHAIN=1.88.0
export CARGO_NET_OFFLINE=true
export RUSTFLAGS=
export RUSTDOCFLAGS=
export CARGO_TARGET_DIR='A:\ToolCache\target\repro-anything'

CARGO_VERSION=$(rustup run 1.88.0 cargo --version)
RUSTC_VERSION=$(rustup run 1.88.0 rustc --version)
case "$CARGO_VERSION" in
    "cargo 1.88.0 "*) ;;
    *) fail "Cargo 1.88.0 is required: $CARGO_VERSION" ;;
esac
case "$RUSTC_VERSION" in
    "rustc 1.88.0 "*) ;;
    *) fail "Rust 1.88.0 is required: $RUSTC_VERSION" ;;
esac

cd "$ROOT"

# One-time exact source seeding when the pinned git2 source is absent from the
# project-local isolated CARGO_HOME. All subsequent gates remain locked offline.
GIT2_SRC=$(find "$CARGO_HOME/registry/src" -mindepth 2 -maxdepth 2 -type d -name 'git2-0.21.0' -print -quit)
if [ -z "$GIT2_SRC" ]; then
    rustup run 1.88.0 cargo fetch --locked --config net.offline=false
fi
rustup run 1.88.0 cargo check --all-targets --locked --offline
rustup run 1.88.0 cargo build --locked --offline --release
