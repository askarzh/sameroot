---
name: setup
description: Set up or repair the Sameroot shared memory on this machine - install the programs, start the node, create a memory or join the one of another machine.
argument-hint: "[invite from the other machine]"
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/show-setup.sh"), Bash(claude mcp list)
---

# Set up the shared memory

The user started this setup. The invite, if the user gave one: `$ARGUMENTS`

## Rules

- Tell the user what a step does before you do it. Do one step at a time.
- Never print, read or copy the content of `owner.key` or `memory.key`. Never ask the user
  to paste a key into the chat.
- Never replace or delete a key, a database or a service that exists.
- If a step fails, show the error and stop. Do not try a different way without the user.
- Run the commands as they are written here. The scripts find the programs on their own.
- If the shell does not find `sameroot`, use its full path, for example
  `~/.local/bin/sameroot`. The state in step 1 shows the directory. Do not change `PATH`.

## 1. Look at the present state

```bash
sh "${CLAUDE_PLUGIN_ROOT}/scripts/show-setup.sh"
```

Do only the steps below that are necessary. Also run `claude mcp list`. If it shows a
server `sameroot` that is not from this plugin, the machine has a memory already. Tell the
user that they need only one of the two, and ask which one to keep.

## 2. Install the programs

This downloads the release from GitHub, checks its checksum, and installs three programs
in `~/.local/bin`:

```bash
sh "${CLAUDE_PLUGIN_ROOT}/scripts/install-programs.sh"
```

## 3. Start the node

This makes a service of the user (systemd on Linux, launchd on macOS) and starts it:

```bash
sh "${CLAUDE_PLUGIN_ROOT}/scripts/node-service.sh" start
```

## 4a. The first machine: create a memory

Do this step when the user gave no invite and the node holds no database. First ask the
user if another machine has their memory already. If it has, do step 4b.

```bash
sameroot owner init
sameroot owner create-db memory --access owner-only
sameroot-mcp keygen
```

If an owner key exists, do not run `owner init`. If a memory key exists, do not run
`keygen`.

Tell the user to keep a backup of both keys: `~/.sameroot-owner/owner.key` and
`~/.sameroot/memory.key`. Nobody can recover them.

## 4b. A second machine: join the memory

Do not run `keygen` here: a second key splits the memory.

1. If the user gave no invite, ask them to run `sameroot invite` on the first machine and
   to paste the result.
2. Join, and wait until the node has the database:

   ```bash
   sameroot join '<invite>'
   for second in $(seq 60); do sameroot status | grep -q '^database ' && break; sleep 1; done
   sameroot status
   ```

3. Give the user these two commands for the **first** machine. `<db>` is the full database
   id, the 64 hex digits after `db=` in the invite: `status` shows only its first digits.
   `<device key>` is the `device` line of `status` on this machine.

   ```bash
   sameroot owner delegate <db> <device key> --name <name of this machine>
   scp -p ~/.sameroot/memory.key <this machine>:.sameroot/memory.key
   ```

4. Ask the user for the certificate that `delegate` printed. It is not a secret. Install
   it here:

   ```bash
   sameroot cert add <certificate>
   ```

5. Compare the memory key. The id must be the same on the two machines:

   ```bash
   sameroot-mcp key-id
   ```

## 5. Connect Claude Code

The memory server reads the key when it starts. Ask the user to type `/reload-plugins`.
If the `memory_*` tools are not there after that, ask them to open `/mcp` and reconnect
`sameroot`, or to start a new session.

Then call `memory_status`. The setup is correct when there are no `warnings` and
`encryption` shows a key id. If the answer says that it cannot tell which database is the
memory, ask the user to set the option `database`: `/plugin configure sameroot@sameroot`.

## 6. Try it

Tell the user to say this in one session: "Remember for all my projects: the staging
database is on port 5433." In a new session they ask: "Which port has the staging
database?"

At the end, tell the user:

- Sameroot is an experiment. Do not store credentials in it.
- Problems and ideas go to https://github.com/askarzh/sameroot/issues. Tell them to
  remove database ids, invites and host names from the text first.
