#!/bin/sh
set -eu
. "$(dirname "$0")/programs.sh"

show() { printf '%-14s %s\n' "$1" "$2"; }
present_or_missing() { if [ -e "$1" ]; then echo "present: $1"; else echo "missing: $1"; fi; }

show machine "$(uname -s) $(uname -m)"
if has_all_programs; then
  show programs "$(command -v sameroot-mcp) ($(sameroot-mcp --version </dev/null 2>/dev/null | head -n 1))"
else
  show programs missing
fi
show "node home" "$node_home"
show "owner key" "$(present_or_missing "${SAMEROOT_OWNER_HOME:-$HOME/.sameroot-owner}/owner.key")"
show "memory key" "$(present_or_missing "${SAMEROOT_MEMORY_KEY:-$node_home/memory.key}")"
if has_all_programs && node_answers; then
  show node running
  sameroot status
else
  show node "no answer"
fi
