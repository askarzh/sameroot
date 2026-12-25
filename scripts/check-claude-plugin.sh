#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
plugin=plugins/claude-code
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

fail() { echo "FAILED: $1" >&2; exit 1; }
expect() { grep -qF -- "$2" <<<"$1" || fail "expected \"$2\" in: $1"; }

awk '/^```markdown$/ {inside = 1; next} /^```$/ {inside = 0} inside' docs/agent-instructions.md \
  >"$scratch/block.md"
diff "$scratch/block.md" "$plugin/memory-block.md" ||
  fail "memory-block.md is not the block of docs/agent-instructions.md"

documented_version="$(sed -n 's/^ *VERSION=\(v[0-9.]*\)$/\1/p' README.md | head -n 1)"
[ -n "$documented_version" ] || fail "README.md names no release version"
grep -qF "SAMEROOT_VERSION:-$documented_version}" "$plugin/scripts/install-programs.sh" ||
  fail "install-programs.sh does not install the release of README.md, $documented_version"

for manifest in .claude-plugin/marketplace.json $plugin/.claude-plugin/plugin.json $plugin/hooks/hooks.json; do
  python3 -m json.tool "$manifest" >/dev/null || fail "$manifest is not valid JSON"
done
for script in "$plugin"/scripts/*.sh; do
  sh -n "$script" || fail "$script"
done

programs="$scratch/programs"
mkdir -p "$programs" "$scratch/home" "$scratch/project"
run_isolated() {
  env -i HOME="$scratch/home" PATH="$programs:/usr/bin:/bin" CLAUDE_PROJECT_DIR="$scratch/project" "$@"
}
session_text() { run_isolated sh "$plugin/scripts/session-instructions.sh"; }

expect "$(session_text)" "not set up"
if output="$(run_isolated sh "$plugin/scripts/start-memory-server.sh" 2>&1)"; then
  fail "the server starts without the programs"
fi
expect "$output" "/sameroot:setup"

for program in sameroot samerootd; do
  printf '#!/bin/sh\nexit "$(cat "$HOME/node-exit-code")"\n' >"$programs/$program"
done
printf '#!/bin/sh\necho "agent=$SAMEROOT_AGENT db=${SAMEROOT_DB-unset}"\n' >"$programs/sameroot-mcp"
chmod +x "$programs"/*
mkdir -p "$scratch/home/.sameroot"

echo 1 >"$scratch/home/node-exit-code"
expect "$(session_text)" "does not run"
echo 0 >"$scratch/home/node-exit-code"
expect "$(session_text)" "## Shared memory (Sameroot)"
cp "$plugin/memory-block.md" "$scratch/project/CLAUDE.md"
[ -z "$(session_text)" ] || fail "the block is given twice"

expect "$(run_isolated SAMEROOT_AGENT= SAMEROOT_DB= sh "$plugin/scripts/start-memory-server.sh")" "agent=claude db=unset"
expect "$(run_isolated SAMEROOT_AGENT=a SAMEROOT_DB=0f sh "$plugin/scripts/start-memory-server.sh")" "agent=a db=0f"

if command -v claude >/dev/null 2>&1; then
  claude plugin validate --strict "$plugin"
  claude plugin validate --strict .
fi
echo "The Claude Code plugin is correct."
