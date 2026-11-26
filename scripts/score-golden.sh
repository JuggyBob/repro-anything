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

METRICS="$ROOT/tool-output/golden-metrics.json"
[ -f "$METRICS" ] || fail "golden metrics are missing: $METRICS"
"$JQ" -e 'type == "object"' "$METRICS" >/dev/null || fail 'golden metrics must be a JSON object'
"$JQ" -e 'has("score") and (.score | type == "number")' "$METRICS" >/dev/null || fail 'golden score is missing or not numeric'
"$JQ" -e 'has("threshold") and (.threshold | type == "number")' "$METRICS" >/dev/null || fail 'golden threshold is missing or not numeric'
"$JQ" -e '.score >= .threshold' "$METRICS" >/dev/null || fail 'golden score is below the frozen threshold'
"$JQ" -e 'has("verdict") and (.verdict == "complete" or .verdict == "partial" or .verdict == "insufficient" or .verdict == "needs_human_input")' "$METRICS" >/dev/null || fail 'golden verdict is outside the frozen vocabulary'

printf 'score_golden_jq=%s\n' "$JQ_VERSION"
printf '%s\n' 'score_golden_schema=asserted'
printf '%s\n' 'score_golden_threshold=asserted'
printf '%s\n' 'score_golden=ok'
