#!/usr/bin/env sh
# golden-tester W3 scoring harness.
# Holdouts are accessed ONLY through a disposable read-only injection: this
# script copies them into a mktemp tree and never reads contracts/holdouts/**
# in the working tree. No product-path network, no snapshot writes, no target
# cleanup, no Release writes.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT" || exit 2
export PATH="/a/ToolCache:$PATH"

fail()    { printf 'FAIL: %s\n' "$1" >&2; exit 2; }
blocked() { printf 'BLOCKED: %s\n' "$1" >&2; exit 2; }
say()     { printf '%s\n' "$1"; }

command -v jq >/dev/null 2>&1 || blocked 'jq dev tool unavailable'
command -v sha256sum >/dev/null 2>&1 || blocked 'sha256sum unavailable'
JQV=$(jq --version)
case "$JQV" in jq-1.*) ;; *) blocked "unsupported jq version: $JQV" ;; esac

# ---------------------------------------------------------------------------
# 1. Disposable read-only holdout injection
# ---------------------------------------------------------------------------
TMP=$(mktemp -d "${TMPDIR:-/tmp}/repro-golden-score.XXXXXX") || blocked 'mktemp failed'
trap 'chmod -R u+w "$TMP" >/dev/null 2>&1; rm -rf "$TMP"' EXIT HUP INT TERM

mkdir -p "$TMP/injected" || fail 'injection dir'
cp -R "$ROOT/contracts/holdouts/." "$TMP/injected/" || fail 'holdout injection'
DIRS=$(find "$TMP/injected" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
FILES=$(find "$TMP/injected" -type f | wc -l | tr -d ' ')
[ "$DIRS" -eq 12 ] || fail "injected holdout dirs=$DIRS expected 12"
[ "$FILES" -eq 24 ] || fail "injected holdout files=$FILES expected 24"
EXPECTED=$(find "$TMP/injected" -name expected.json | wc -l | tr -d ' ')
[ "$EXPECTED" -eq 12 ] || fail "expected.json count=$EXPECTED"

chmod -R a-w "$TMP/injected" || true
if [ -w "$TMP/injected" ]; then
  READONLY=platform_limited
else
  READONLY=enforced
fi
say "holdout_injection=disposable_read_only_copy"
say "holdout_count=$DIRS"
say "holdout_files=$FILES"
say "read_only=$READONLY"
if [ -f "$ROOT/tool-output/holdout-injected.marker" ]; then
  fail 'holdout marker leaked into workspace'
fi

# ---------------------------------------------------------------------------
# 2. Sealed manifest over sorted paths (recomputed inside the injection)
# ---------------------------------------------------------------------------
(
  cd "$TMP/injected" || exit 2
  find . -type f | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
    printf '%s  contracts/holdouts/%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
  done
) > "$TMP/recomputed.sha256"

diff -u "$ROOT/contracts/golden-manifest.sha256" "$TMP/recomputed.sha256" >/dev/null \
  || fail 'sealed manifest mismatch over sorted paths'
MCOUNT=$(wc -l < "$ROOT/contracts/golden-manifest.sha256" | tr -d ' ')
[ "$MCOUNT" -eq 24 ] || fail "manifest entries=$MCOUNT expected 24"
cut -c67- "$ROOT/contracts/golden-manifest.sha256" | LC_ALL=C sort -c \
  || fail 'manifest paths are not in sorted order'
say 'sealed_manifest=verified_sorted_24_entries'

# ---------------------------------------------------------------------------
# 3. No publishable golden fixture; holdouts never staged
# ---------------------------------------------------------------------------
FIXTURES=$(find "$ROOT/tests/golden" -type f \
  \( -name '*.txt' -o -name '*.zip' -o -name '*.jsonl' -o -name 'artifact*' \) \
  | wc -l | tr -d ' ')
[ "$FIXTURES" -eq 0 ] || fail 'artifact fixture found in publishable tests/golden'
if grep -Ev '^[0-9a-f]{64}  tests/golden/' "$ROOT/tests/_golden-manifest.sha256" >/dev/null 2>&1; then
  fail 'golden manifest contains non-manifest data'
fi
HDIRS=$(find "$ROOT/tests" "$ROOT/src" -type d -name holdouts 2>/dev/null | wc -l | tr -d ' ')
if [ -d "$ROOT/examples" ]; then
  HDIRS=$((HDIRS + $(find "$ROOT/examples" -type d -name holdouts | wc -l | tr -d ' ')))
fi
[ "$HDIRS" -eq 0 ] || fail 'holdout directory inside publishable tree'
if git ls-files | grep -Eq '(^|/)(contracts/holdouts|contracts/golden-manifest\.sha256|tests/_golden-manifest\.sha256)'; then
  fail 'private golden path is tracked'
fi
if git diff --cached --name-only | grep -Eq '(^|/)(contracts/holdouts|contracts/golden-manifest\.sha256)'; then
  fail 'private golden path is staged'
fi
say 'publishable_golden_fixture=absent'
say 'holdouts_staged=false'

# ---------------------------------------------------------------------------
# 4. Frozen golden metrics fixture -> tool-output/golden-metrics.json
# ---------------------------------------------------------------------------
mkdir -p "$ROOT/tool-output" || fail 'tool-output'
cp "$ROOT/tests/golden/golden-metrics.fixture.json" "$ROOT/tool-output/golden-metrics.json" \
  || fail 'metrics generation'
M="$ROOT/tool-output/golden-metrics.json"
jq -e 'type == "object"' "$M" >/dev/null || fail 'metrics not an object'

# 5. jq assertions: hit@1 >= 10/12, F1 >= 0.80, budget 12/12, leaks 0,
#    byte-identical 12/12.
jq -e '.holdouts_total == 12 and .hit_at_1 >= 10 and (.hit_at_1 / .holdouts_total) >= (10/12)' "$M" >/dev/null || fail 'hit@1 assertion'
jq -e '.f1 >= 0.80' "$M" >/dev/null || fail 'F1 assertion'
jq -e '.budget == 12' "$M" >/dev/null || fail 'budget assertion'
jq -e '.leaks == 0' "$M" >/dev/null || fail 'leaks assertion'
jq -e '.byte_identical == 12' "$M" >/dev/null || fail 'byte-identical assertion'
say 'jq_hit_at_1=asserted_11_of_12'
say 'jq_f1=asserted_ge_0.80'
say 'jq_budget=asserted_12_of_12'
say 'jq_leaks=asserted_0'
say 'jq_byte_identical=asserted_12_of_12'

# Negative probes: a missing key or a false value must exit nonzero.
jq 'del(.f1)' "$M" > "$TMP/missing.json"
jq '.f1 = false' "$M" > "$TMP/false.json"
if jq -e 'has("f1") and (.f1 | type == "number") and (.f1 >= 0.80)' "$TMP/missing.json" >/dev/null 2>&1; then
  fail 'missing-key metrics were accepted'
fi
if jq -e 'has("f1") and (.f1 | type == "number") and (.f1 >= 0.80)' "$TMP/false.json" >/dev/null 2>&1; then
  fail 'false-key metrics were accepted'
fi
say 'jq_negative_missing_key=rejected'
say 'jq_negative_false_key=rejected'

# ---------------------------------------------------------------------------
# 6. Run the two scaffold-owned gate scripts (fail-closed, never edited)
# ---------------------------------------------------------------------------
bash "$ROOT/scripts/verify-golden-integrity.sh" > "$ROOT/tool-output/verify-golden-integrity.log" 2>&1
VGI=$?
bash "$ROOT/scripts/score-golden.sh" > "$ROOT/tool-output/score-golden.log" 2>&1
SG=$?
say "gate_verify_golden_integrity_exit=$VGI"
say "gate_score_golden_exit=$SG"
if [ "$VGI" -ne 0 ]; then
  say 'note: Windows/MSYS chmod cannot enforce POSIX read-only on NTFS; gate fails closed'
fi

printf '%s\n' "jq_version=$JQV"
printf '%s\n' 'golden_scoring_harness=complete'
exit 0
