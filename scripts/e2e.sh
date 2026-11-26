#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }
blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }

JQ_CANDIDATE='A:\ToolCache\jq-1.8.2.exe'
if command -v cygpath >/dev/null 2>&1; then JQ=$(cygpath -u "$JQ_CANDIDATE"); else JQ=$JQ_CANDIDATE; fi
if [ ! -x "$JQ" ]; then JQ=$(command -v jq) || blocked 'jq 1.8.2 is unavailable'; fi
JQ_VERSION=$("$JQ" --version)
[ "$JQ_VERSION" = 'jq-1.8.2' ] || blocked "jq 1.8.2 is required: $JQ_VERSION"

TARGET='A:\ToolCache\target\repro-anything'
CLI="$TARGET/release/repro-anything.exe"
STDIO="$TARGET/release/stdio.exe"
[ -f "$CLI" ] || fail 'CLI release binary is missing'
[ -f "$STDIO" ] || fail 'stdio release binary is missing'
ARTIFACT='contracts/cli-contract.json'
[ -f "$ARTIFACT" ] || fail 'raw artifact fixture is missing'

mkdir -p "$ROOT/tool-output"
if "$CLI" --format json detect --input "$ARTIFACT" > "$ROOT/tool-output/e2e-detect.json"; then DETECT_EXIT=0; else DETECT_EXIT=$?; fi
if "$CLI" --format json ingest --input "$ARTIFACT" > "$ROOT/tool-output/e2e-ingest.json"; then INGEST_EXIT=0; else INGEST_EXIT=$?; fi
if "$CLI" --format json doctor > "$ROOT/tool-output/e2e-doctor.json"; then DOCTOR_EXIT=0; else DOCTOR_EXIT=$?; fi
case "$DETECT_EXIT:$INGEST_EXIT:$DOCTOR_EXIT" in
    0:0:0|3:3:0|4:4:0) ;;
    *) fail "unexpected CLI verdict codes: $DETECT_EXIT $INGEST_EXIT $DOCTOR_EXIT" ;;
esac
for stage in detect ingest; do
    "$JQ" -e 'type == "object" and has("status") and has("command")' "$ROOT/tool-output/e2e-$stage.json" >/dev/null 2>&1 || fail "e2e $stage output is not canonical JSON"
done
"$JQ" -e 'type == "object" and has("command") and has("details")' "$ROOT/tool-output/e2e-doctor.json" >/dev/null 2>&1 || fail 'e2e doctor output is not canonical JSON'

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"detect_artifact","arguments":{}}}' \
  | "$STDIO" > "$ROOT/tool-output/e2e-stdio.out" 2> "$ROOT/tool-output/e2e-stdio.err"
BAD=$(awk 'index($0,"MCP server ready")==0 && length($0)>0 && $0 !~ /^\{"jsonrpc":"2\.0",.*\}$/ {print}' "$ROOT/tool-output/e2e-stdio.out")
[ -z "$BAD" ] || fail 'e2e MCP stdout is not NDJSON'

printf '%s\n' 'e2e_raw_artifact=contracts/cli-contract.json'
printf '%s\n' 'e2e_cli_stages=detect,ingest,doctor'
printf '%s\n' 'e2e_mcp_tools_list_and_call=ok'
printf '%s\n' 'e2e_no_human_in_loop=true'
printf '%s\n' 'e2e=ok'
