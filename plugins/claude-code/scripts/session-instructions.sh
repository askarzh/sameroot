#!/bin/sh
set -eu
. "$(dirname "$0")/programs.sh"
plugin_directory="$(dirname "$0")/.."
block_title="## Shared memory (Sameroot)"

instruction_files_have_the_block() {
  for instruction_file in \
    "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/CLAUDE.md" \
    "${CLAUDE_PROJECT_DIR:-$PWD}/CLAUDE.md" \
    "${CLAUDE_PROJECT_DIR:-$PWD}/CLAUDE.local.md"; do
    if grep -qF "$block_title" "$instruction_file" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

if ! has_all_programs || [ ! -d "$node_home" ]; then
  echo "The Sameroot plugin is installed, but the shared memory is not set up on this machine. If the user asks about it, tell them to run /sameroot:setup."
elif ! node_answers; then
  echo "The Sameroot node does not run on this machine, so the shared memory does not work. Tell the user. /sameroot:setup starts the node."
elif ! instruction_files_have_the_block; then
  cat "$plugin_directory/memory-block.md"
fi
