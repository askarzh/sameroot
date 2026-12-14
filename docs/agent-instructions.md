# Instructions for agents that share a memory

`sameroot-mcp` gives agents the tools of a shared memory. The tools do not tell an agent
how to organize that memory. Without a method, these faults occur in real use:

- A record stays after a later change makes it wrong, and other agents follow it.
- A record points to a file in `/tmp` or in a session scratchpad. The other machines
  cannot read that file.
- An agent stores the state of a branch or a test count as a decision. The next agent
  takes it as a fact after the branch has changed.
- A task stops in the middle, and the next agent on another machine does not know where
  to continue.

The block below is a method that prevents these faults. It comes from the use of one
memory by Claude Code, Codex and Antigravity on several machines.

## Where to put the block

Copy the block into the instruction file that each of your agents reads at the start of
a session:

| Agent | File |
|---|---|
| Claude Code | `~/.claude/CLAUDE.md` (all projects) or `CLAUDE.md` in a repository |
| Codex | `~/.codex/AGENTS.md` (all projects) or `AGENTS.md` in a repository |
| Antigravity | `~/.gemini/GEMINI.md` |

Use one file for all agents if you can, for example one file and links to it. Then the
agents follow the same rules.

An agent with no instruction file still gets one hint: at connect time, `sameroot-mcp`
tells it to list `rules/` and to read the keys that apply. You can write the block, or
parts of it, to `rules/` keys for these agents.

## The block

```markdown
## Shared memory (Sameroot)

All my agents on all my machines share one memory: the MCP server `sameroot`. Each agent
signs its writes with its own key. Use it when the `memory_*` tools are available.

- At the start of a task, call `memory_list` with `keys_only` for `rules/`,
  `decisions/<project>/` and `handoff/<project>/`. Read the keys that apply with
  `memory_get`.
- `<project>` is the name of the repository directory.
- In an interactive session, also list `inbox/owner/`. Show the open items to the owner.
  Delete an item when the owner has seen it.
- When the owner corrects you, or decides something that applies on other machines,
  write `rules/<topic>` or `decisions/<project>/<topic>`.
- `decisions/` holds only owner decisions and checked facts with their source. Do not
  write commit hashes of feature branches, test counts or branch state there.
- When you stop and the work is not finished, write `handoff/<project>/<topic>`: the
  state, the commits, the tests, the next step, the branch and the machine. Delete the
  key when the work is done.
- Do not point to a session-local path, a scratchpad or `/tmp`. Put the content in a key
  or in the repository.
- When your change makes a record wrong, update or delete that record in the same task.
  This includes a record that says "X must change" and an older decision that a new one
  overrides.
- A background job writes its result or its blocker to
  `inbox/owner/<YYYY-MM-DD>-<topic>`.
- Write one fact in each key. A write replaces the whole value of a key.
- If `memory_get` gives `found: true` without `value`, the value has not arrived yet. Do
  not treat it as empty. Try again later.
- If `memory_status` shows `offline: true` or no peers, tell the owner.
- Do not write credentials, keys or tokens.
```

## The key prefixes

| Prefix | Content | Who writes | When it goes |
|---|---|---|---|
| `rules/` | How all agents work, on all projects | An agent, after a correction or a decision of the owner | When the owner changes the rule |
| `decisions/<project>/` | Owner decisions and checked facts, each with its source | An agent, for the owner | When a new decision overrides it |
| `handoff/<project>/` | The state of work that is not finished | The agent that stops | When the work is done |
| `inbox/owner/` | Questions and results for the owner | Agents and background jobs | When the owner has seen it |

`rules/` changes the behavior of every agent. Limit who can write it:

- Give each agent a name of its own in `SAMEROOT_AGENT`.
- Give an agent that reads content from outside, such as web pages or mail, a small
  `SAMEROOT_WRITE_PREFIXES`, for example `inbox`. Then a prompt injection cannot write
  `rules/` through that agent. See [mcp.md](mcp.md#configuration).
- `memory_provenance` shows which agent wrote a key. `memory_verify` checks the
  signature and the proof of inclusion of its value.

## How to change the block

- Use other prefixes if you like, but use the same prefixes in all instruction files.
- Add a rule for a group of repositories, for example `decisions/<group>/common/` for
  facts that apply to more than one of them.
- Keep facts that apply to one machine only in the agent's local memory, not in the
  shared memory.
