#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

RMCP_DIR=$(find "$ROOT/.cargo-home/registry/src" -mindepth 2 -maxdepth 2 -type d -name 'rmcp-3.11.0' -print -quit)
if [ -z "$RMCP_DIR" ]; then
    printf '%s\n' 'rmcp 3.11.0 registry source is unavailable' >&2
    exit 2
fi
if [ -e "$RMCP_DIR/.githooks" ] || [ -e "$RMCP_DIR/.git" ]; then
    printf '%s\n' 'rmcp registry layout can satisfy the core.hooksPath mutation condition' >&2
    exit 2
fi

if BEFORE=$(git config --local --get core.hooksPath); then
    :
else
    BEFORE='<unset>'
fi

"$ROOT/scripts/build.sh"

if AFTER=$(git config --local --get core.hooksPath); then
    :
else
    AFTER='<unset>'
fi

if [ "$BEFORE" != "$AFTER" ]; then
    printf '%s\n' "core.hooksPath changed from $BEFORE to $AFTER" >&2
    exit 1
fi

printf '%s\n' 'rmcp_registry_hook_layout=absent'
printf '%s\n' "core.hooksPath=$AFTER"
printf '%s\n' 'rmcp_core_hooksPath=unchanged'
