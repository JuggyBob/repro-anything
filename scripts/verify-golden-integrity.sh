#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }

HOLDOUTS="$ROOT/contracts/holdouts"
[ -d "$HOLDOUTS" ] || fail 'private holdouts are missing'
COUNT=$(find "$HOLDOUTS" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
[ "$COUNT" -eq 12 ] || fail "expected 12 holdout directories, found $COUNT"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/repro-golden.XXXXXX")
WIN_PATH=''
cleanup() {
    if [ -n "$WIN_PATH" ]; then
        if MSYS2_ARG_CONV_EXCL='*' icacls "$WIN_PATH" /remove:d '*S-1-1-0' /T /Q >/dev/null 2>&1; then :; fi
    fi
    if chmod -R u+w "$TMP" >/dev/null 2>&1; then :; fi
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$TMP/source/contracts"
cp -R "$ROOT/src" "$ROOT/tests" "$ROOT/scripts" "$TMP/source/"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$ROOT/rust-toolchain.toml" "$TMP/source/"
cp -R "$ROOT/contracts/." "$TMP/source/contracts/"
cp -R "$HOLDOUTS/." "$TMP/source/contracts/holdouts/"

INJECTED=$(find "$TMP/source/contracts/holdouts" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
[ "$INJECTED" -eq 12 ] || fail 'holdout injection into disposable copy failed'

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        command -v icacls >/dev/null 2>&1 || fail 'icacls is required for the Windows read-only assertion'
        WIN_PATH=$(cygpath -w "$TMP/source")
        MSYS2_ARG_CONV_EXCL='*' icacls "$WIN_PATH" /deny '*S-1-1-0:(OI)(CI)(W,D)' /Q >/dev/null || fail 'icacls deny failed'
        PLATFORM=windows
        READONLY_COMMAND="icacls $WIN_PATH /deny Everyone:(OI)(CI)(W,D) /Q"
        ;;
    *)
        chmod -R a-w "$TMP/source"
        PLATFORM=posix
        READONLY_COMMAND='chmod -R a-w disposable-copy'
        ;;
esac

if [ "$PLATFORM" = windows ]; then
    ACL=$(MSYS2_ARG_CONV_EXCL='*' icacls "$WIN_PATH")
    case "$ACL" in
        *'(DENY)'*'(W,D)'*) ;;
        *) fail 'read-only ACL deny is absent from the disposable copy' ;;
    esac
else
    if [ -w "$TMP/source" ]; then fail 'disposable copy is not read-only'; fi
fi
if [ -f "$ROOT/tool-output/holdout-injected.marker" ]; then fail 'holdout marker leaked into workspace'; fi

printf '%s\n' 'golden_holdouts=12'
printf '%s\n' 'golden_injection_target=disposable_read_only_copy'
printf 'golden_readonly_platform=%s\n' "$PLATFORM"
printf 'golden_readonly_command=%s\n' "$READONLY_COMMAND"
printf '%s\n' 'golden_workspace_untouched=true'
printf '%s\n' 'golden_integrity=ok'
