#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

export CHECK_HANDOFFS_CONTRACT_VERSION=1.1.0
exec pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "$ROOT/scripts/check-handoffs.ps1"
