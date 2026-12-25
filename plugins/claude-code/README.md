# Sameroot for Claude Code

This plugin gives Claude Code a memory that all your machines share. A note that Claude
writes on your laptop is there for Claude on your server. There is no central server, and
the notes are encrypted with your key.

> **Experimental.** Do not store credentials in the memory. The format can change, and an
> upgrade can need a new database.

## Install

Type in a Claude Code session:

```
/plugin marketplace add askarzh/sameroot
/plugin install sameroot@sameroot
/reload-plugins
/sameroot:setup
```

The plugin needs Linux (x86-64 or arm64) or macOS on Apple Silicon.

**On a second machine**, install the plugin in the same way. Then run `sameroot invite` on
the first machine, and give the result to the setup: `/sameroot:setup <invite>`.

## Try it

1. In one session, say: "Remember for all my projects: the staging database is on port
   5433."
2. In a new session, ask: "Which port has the staging database?"
3. With two machines: stop in the middle of a task and say: "Write a handoff for this to
   sameroot." On the other machine, open the same project and say: "Continue from the
   handoff."

## What it adds to Claude Code

| Part | What it does |
|---|---|
| Server `sameroot` | The tools `memory_set`, `memory_get`, `memory_list` and [others](../../docs/mcp.md#tools) |
| A hook at the start of a session | Gives Claude [the rules](memory-block.md) for the memory: what to read first, where to write decisions and hand-offs. If your `CLAUDE.md` has these rules, the hook gives nothing |
| `/sameroot:setup` | The setup, step by step. Run it again to continue an incomplete setup, or to start the node |

The rules make the memory a source of instructions for your agents. Read
[Security](../../docs/agent-instructions.md#security) before you use it with agents that
read content from outside.

## What the setup changes on your machine

- It downloads the programs `sameroot`, `samerootd` and `sameroot-mcp` from the
  [releases](https://github.com/askarzh/sameroot/releases), checks their checksum, and puts
  them in `~/.local/bin`.
- It makes a service of your user: `~/.config/systemd/user/sameroot.service` on Linux, or
  `~/Library/LaunchAgents/sameroot.node.plist` on macOS.
- It creates your keys and the database: `~/.sameroot-owner` and `~/.sameroot`. Keep a
  backup of `~/.sameroot-owner/owner.key` and `~/.sameroot/memory.key`.

The node connects to your other machines directly, or through the public relays of
[iroh](https://iroh.computer). The relays forward encrypted traffic.

## Options

`/plugin configure sameroot@sameroot` changes the options of the plugin:

- **Agent name:** the name that signs the writes of this machine, for example
  `claude-laptop`.
- **Database id:** necessary only when the node holds more than one database.

If your node has another home than `~/.sameroot`, set `SAMEROOT_HOME` in the environment
of Claude Code.

## Remove it

1. Ask Claude: "Run `node-service.sh remove` of the Sameroot plugin." This stops the node
   and removes the service.
2. Type `/plugin uninstall sameroot@sameroot`.
3. Your memory and your keys stay in `~/.sameroot` and `~/.sameroot-owner`. Delete these
   directories only if you do not need the memory on any machine.

## Tell us what fails

Please open an [issue](https://github.com/askarzh/sameroot/issues) with your platform and
the output of `sameroot --version`. Remove database ids, invites and host names from the
text first. Report security problems [privately](../../SECURITY.md).
