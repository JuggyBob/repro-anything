#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() { printf '%s\n' "$1" >&2; exit 2; }

EXPECTED=$(cat <<'EOF'
# ---------------------------------------------------------------------------
# Internal orchestration files — never commit, never sync to Release, never
# publish. The main agent is an ORCHESTRATOR ONLY: it writes no code, inspects
# no implementation, runs no tests, and makes every architecture, bug-triage
# and next-step decision itself while delegating 100% of implementation, tests,
# docs and CI to sub-agents pinned exclusively to opencode-go/hungerg-free.
# Its deliverable is concrete, bug-free, tested native Rust with command evidence.
# ---------------------------------------------------------------------------
AGENTS.md
FINAL_BUILD_PROMPT.md
CONTRACTS.md
OWNERS.md
docs/adr/
docs/contracts/
contracts/holdouts/
contracts/receipts/
opencode.jsonc
.opencode/
orchestration/
requests/
handoff/
reports/

# Rust build / runtime output
/target/
**/*.rs.bk
*.pdb
*.dylib
*.so
*.dll

# runtime output / secrets
.repro/
.repro-anything/
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
credentials*.json
*.log
.DS_Store
Thumbs.db
.idea/
.vscode/*
!.vscode/settings.json
EOF
)

ACTUAL=$(sed -n '1,48p' "$ROOT/.gitignore")
[ "$ACTUAL" = "$EXPECTED" ] || fail 'mandated .gitignore block is not byte-exact'

TRACKED=$(git ls-files)
for private in AGENTS.md FINAL_BUILD_PROMPT.md CONTRACTS.md OWNERS.md opencode.jsonc; do
    if printf '%s\n' "$TRACKED" | grep -Fxq "$private"; then fail "private file is tracked: $private"; fi
done

printf '%s\n' 'gitignore_block_bytes=exact'
printf '%s\n' 'private_files_tracked=none'
printf '%s\n' 'internal_hygiene=ok'
