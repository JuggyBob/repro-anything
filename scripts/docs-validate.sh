#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }
fail() { printf '%s\n' "$1" >&2; exit 2; }

JQ_CANDIDATE='A:\ToolCache\jq-1.8.2.exe'
if command -v cygpath >/dev/null 2>&1; then JQ=$(cygpath -u "$JQ_CANDIDATE"); else JQ=$JQ_CANDIDATE; fi
if [ ! -x "$JQ" ]; then JQ=$(command -v jq) || blocked 'jq 1.8.2 is unavailable'; fi
JQ_VERSION=$("$JQ" --version)
[ "$JQ_VERSION" = 'jq-1.8.2' ] || blocked "jq 1.8.2 is required: $JQ_VERSION"
for doc in "$ROOT"/docs/*.md; do
    [ -f "$doc" ] || fail 'docs directory is empty'
    awk 'NR==1 && $0 !~ /^#/ {exit 1}' "$doc" || fail "document has no title: $doc"
done
for json in "$ROOT"/contracts/*.json; do
    "$JQ" -e 'type == "object" or type == "array"' "$json" >/dev/null || fail "invalid contract JSON: $json"
done
[ -f "$ROOT/README.md" ] || fail 'README.md is missing'
awk 'NR==1 && $0 !~ /^#/ {exit 1}' "$ROOT/README.md" || fail 'README.md has no title'
NET=$(awk '/curl |wget |Invoke-WebRequest|npm install|npx / {print}' "$ROOT"/scripts/*.sh | awk 'index($0,"verify-mcp-inspector.sh")==0 {print}')
[ -z "$NET" ] || fail "network invocation found on a product script path: $NET"

printf '%s\n' 'docs_titles=valid'
printf '%s\n' 'contracts_json=valid'
printf '%s\n' 'product_scripts_network=absent'
printf '%s\n' 'docs_validate=ok'
