#!/bin/sh
set -eu
. "$(dirname "$0")/programs.sh"

if ! command -v sameroot-mcp >/dev/null 2>&1; then
  echo "sameroot-mcp is not installed. Run /sameroot:setup in Claude Code." >&2
  exit 1
fi

[ -n "${SAMEROOT_DB:-}" ] || unset SAMEROOT_DB
[ -n "${SAMEROOT_AGENT:-}" ] || SAMEROOT_AGENT=claude
export SAMEROOT_AGENT

exec sameroot-mcp
