#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }

TARGET='A:\ToolCache\target\repro-anything'
STDIO="$TARGET/release/stdio.exe"
[ -f "$STDIO" ] || fail 'stdio release binary is missing'
[ -z "${CARGO_TARGET_DIR-}" ] || [ "$CARGO_TARGET_DIR" = "$TARGET" ] || fail "unapproved CARGO_TARGET_DIR: $CARGO_TARGET_DIR"

mkdir -p "$ROOT/tool-output"

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"verify","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doctor","arguments":{}}}' \
  | "$STDIO" > "$ROOT/tool-output/verify-stdio.out" 2> "$ROOT/tool-output/verify-stdio.err"
[ "$(wc -l < "$ROOT/tool-output/verify-stdio.err")" -gt 0 ] || fail 'stderr readiness is missing'
# Canonical readiness line: marker followed by both frozen protocol eras.
# Match the entire line exactly (not a fixed token index) and fail closed.
grep -Fxq 'repro-anything MCP server ready; eras=2026-07-28,2025-11-25' "$ROOT/tool-output/verify-stdio.err" || fail 'stderr readiness line is missing or malformed'
BAD=$(awk 'length($0)>0 && $0 !~ /^\{"jsonrpc":"2\.0",.*\}$/ {print}' "$ROOT/tool-output/verify-stdio.out")
[ -z "$BAD" ] || fail "non-NDJSON stdout: $BAD"
TOOLS_LINE=$(awk 'index($0,"\"tools\":[")>0 {print; exit}' "$ROOT/tool-output/verify-stdio.out")
COUNT=$(printf '%s' "$TOOLS_LINE" | grep -o '"name":"' | wc -l | tr -d ' ')
[ "$COUNT" -eq 16 ] || fail "expected 16 advertised tools in tools/list, found $COUNT"
awk 'index($0,"\"structuredContent\"")>0 {found=1} END {exit(found?0:1)}' "$ROOT/tool-output/verify-stdio.out" || fail 'tool result lacks structuredContent'
printf '%s\n' 'stdio_stdout_ndjson_pure=true'
printf '%s\n' 'stdio_stderr_readiness=true'
printf '%s\n' 'stdio_tools=16'
printf '%s\n' 'stdio_tool_call_structured=true'
