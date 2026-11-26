#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }
fail() { printf '%s\n' "$1" >&2; exit 2; }

# Dev-only, non-publishable job. No network, no product dependency on Node.
command -v node >/dev/null 2>&1 || blocked 'node is unavailable'
command -v npm >/dev/null 2>&1 || blocked 'npm is unavailable'
case "$(node --version)" in v24.22.1) ;; *) blocked 'node 24.22.1 is required' ;; esac
case "$(npm --version)" in 11.19.1) ;; *) blocked 'npm 11.19.1 is required' ;; esac

INSPECTOR_DIR="$ROOT/.dev-tool-home/node_modules/@modelcontextprotocol/inspector"
[ -d "$INSPECTOR_DIR" ] || blocked 'pinned inspector is not installed locally'
VERSION=$(awk -F'"' '/"version"/ {print $4; exit}' "$INSPECTOR_DIR/package.json")
[ "$VERSION" = '2.16.0' ] || blocked 'inspector 2.16.0 is required'
INTEGRITY='sha512-eZjQQE0ZRI4UsLPkQXYHaQ/PgWdERcx66l0qneH2bIwRpAGrXlK+4xV/M3Q68OnBFLfDXJjy2Dj09GZuB38wnw=='
grep -Fq "$INTEGRITY" "$ROOT/.dev-tool-home/package-lock.json" || blocked 'inspector integrity entry is absent'
printf '%s\n' 'mcp_inspector_pin=2.16.0'
printf '%s\n' 'mcp_inspector_integrity=verified'
printf '%s\n' 'mcp_inspector_job=dev-only; no network; no product dependency'
