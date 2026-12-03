# Shared memory for agents: `sameroot-mcp`

`sameroot-mcp` is an MCP server (stdio) over the local Sameroot node. Every agent on
every machine whose node replicates the same database sees the same memory. A
write is a signed ledger record, pushed to the other nodes at once: on the
prototype mesh it is readable 30 ms later on a nearby server and 90 ms later
across a 111 ms link.

**Values and key names are encrypted.** The ledger is readable by every node, so
the memory seals each value and hides each key name with the owner's memory key (see
Encryption). Signed headers stay readable: who wrote, when, value sizes, and the
depth of a key. Don't store credentials.

## Tools

| Tool | Arguments | Result |
|---|---|---|
| `memory_status` | — | Device, `offline` (the node has no peer connections), databases (records, root, peers, `valuesMissing`, and `writeError` when the node cannot write), selected database, encryption key id |
| `memory_set` | `key`, `value` (any JSON) | The record id and time, `encrypted` |
| `memory_get` | `key` | `found`, `value`, `encrypted`, `signer`, `ts`, `id` |
| `memory_list` | `prefix`, `limit` (default 100, at most 1000), `after` (the previous `next`), `keys_only` | `count` (all keys), `items` (one page, in key order), `next` |
| `memory_delete` | `key` | A signed tombstone (the ledger keeps the record) |
| `memory_provenance` | `key` | Who wrote the current value, when, and its id |

Keys are paths (`notes/topic`, `tasks/42`). Values are JSON, sealed before storage.

## Configuration

- `SAMEROOT_HOME`: the node's home (default `~/.sameroot`).
- `SAMEROOT_DB`: the database id or a prefix of it. Required when the node holds
  more than one database.
- `SAMEROOT_MEMORY_KEY`: the memory key file (default `$SAMEROOT_HOME/memory.key`).
- `SAMEROOT_AGENT`: this agent's name (`a-z`, `0-9`, `-`, `_`; e.g. `claude`, `codex`,
  `agy`). The node signs the agent's writes with a key of its own under a certificate
  from the device, so one agent can be revoked alone (`sameroot void <cert>`). Without
  it, writes are signed by the device.
- `SAMEROOT_PLAIN_NAMES=1`: store key names as they are (values stay sealed).
- `SAMEROOT_ALLOW_PLAINTEXT=1`: without a key, write unsealed values instead of
  refusing.

After a succession (`sameroot owner succeed`), `SAMEROOT_DB` may keep naming the old
database: the node sends its requests to the successor it follows.

## The shared subspace

By default the memory writes in the owner's subspace: every agent of the owner writes
one memory, and each agent signs with its own certified key. A database whose rules let
many writers write the shared subspace (`public-shared`, `shared-writers`,
`namespace-per-writer`; see [operations.md](operations.md#the-rules-of-a-database)) is
used with `SAMEROOT_SUBSPACE=shared`:

- Each agent writes under `agents/<its key>/`, and the rule `namespace-per-writer` lets
  it write nowhere else. Every node enforces that.
- The key is the agent's own key in the shared subspace
  (`agents/<origin>/<name>.shared.key` in the node's home). `<origin>` is the first
  database of the succession chain, so a succession keeps the key and the name. A key
  file of an older version under `agents/<db>/` moves there. The key has no
  certificate, because a certificate covers only the owner's subspace, and it does not
  rotate. `memory_status` shows it under `writes`.
- `memory_get` and `memory_provenance` take `writer` (a key in hex) to read another
  agent's key; `memory_list` takes `writer`, or `writer: "all"` for every agent's keys,
  each with its `writer`.
- Names stay hidden and values sealed, inside the agent's prefix. The tokens of a
  name in the shared subspace depend on the writer's key too (see Encryption), so two
  agents that use the same name get unrelated tokens.

`writer` is the name in the path, not a proof of who wrote:

- Only the rule `namespace-per-writer` binds the name: there a key writes only under
  its own name. Under `public-shared` and `shared-writers`, any key that may write can
  write under the name of another agent.
- Each entry in the shared subspace has `signedByWriter`. It is `false` when another
  key signed the entry.
- A local client of the node's socket can choose any agent name. The socket belongs to
  the user (mode 0600), so this gives no access to a stranger.

```bash
claude mcp add --scope user team -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=claude \
  -e SAMEROOT_SUBSPACE=shared -- "$(command -v sameroot-mcp)"
```

## Encryption

Application-level, as the vision puts it: the platform serves anything to anyone;
the memory seals what it stores (`crates/sameroot-seal`).

- **Bound to the database's lineage:** a sealed value names the first database of
  its succession chain, the origin, which the node derives from the geneses. Values a
  succession carries stay readable in the successor, and every client of the chain
  seals alike, whichever member `SAMEROOT_DB` names. A node that holds only a
  successor, without its predecessors, can't name the origin and refuses to seal.
- **Key:** 32 random bytes in a file with mode 0600, the same on all of the owner's
  devices. Create it once with `sameroot-mcp keygen`, copy it to the other devices
  over a secure channel (`scp`, never chat), and keep a backup. `sameroot-mcp key-id`
  prints its id.
- **Cipher:** XChaCha20-Poly1305 with a random 24-byte nonce per value. Equal values
  give unrelated ciphertexts, so their hashes reveal nothing.
- **Format (version 2):** `"SRS2" ‖ key id (8) ‖ nonce (24) ‖ ciphertext and tag`.
  The associated data is `"sameroot sealed value 2" ‖ 0x00 ‖ origin (32) ‖ subspace
  tag ‖ stored path`. The subspace tag is `0x00` for the shared subspace and
  `0x01 ‖ key (32)` for the subspace of a key.
- **Bound to the subspace:** the memory seals for the subspace that the write goes to:
  `shared` with `SAMEROOT_SUBSPACE=shared`, otherwise the subspace that the node writes
  in. The memory asks the node for that subspace before each sealed write
  (`write.subspace`; a node without that request gives `writesAs` in its `status`), so
  a certificate added since the last write is already in the first commit. It opens a
  value with the subspace of its entry. A sealed value copied to the same path in
  another subspace of the chain doesn't open, so nobody can make a value look as if its
  writer put it there. If the node reports another subspace for a write than the memory
  sealed for (a change between the question and the write), the memory seals the value
  again and writes it again.
- **Version 1:** values written before version 2 start with `"SRS1"`, and their
  associated data has no subspace. They still open, with the origin and the path only.
  The memory writes version 2 only.
- **A new owner key** (a later step of succession) changes the owner's subspace. Such
  a succession must seal the carried values again, as a new memory key does.
- **Reading:** a sealed value opens with the key. Without it, `memory_get` reports
  `{"sealed": true, "readable": false}`, and the CLI shows `[sealed · key … · N bytes]`.
  Values written before encryption still read as plaintext.
- **Writing or deleting without a key** is refused unless `SAMEROOT_ALLOW_PLAINTEXT=1`:
  a deletion without a key would put the name in plain text into the ledger.
- **Hidden names:** a key such as `notes/topic` is stored at `~/<t1>/<t2>`. Each token
  is a keyed BLAKE3 MAC of the component and the tokens before it (128 bits, base32,
  under a subkey of the memory key). The real name travels inside the sealed value
  (`{"$sameroot": 1, "key": …, "value": …}`). The same name gives the same tokens on
  every device with the key, so `memory_get` and prefix listings (whole components:
  `notes/`) work as before. Keys written before names were hidden are still found
  under their plain names.
- **Hidden names for each writer:** in the shared subspace, each token is a MAC under
  a second subkey, with the writer's key (the key in `agents/<writer>/`) as the first
  input. Two agents that write the same name get unrelated tokens, so a reader of the
  ledger can't see that they used the same name. A reader with the memory key finds
  the name of another agent with `writer`. Names in the owner's subspace keep their
  tokens.
- **Not hidden:** signers, times, value sizes, the depth of a key, and which keys of
  one writer share a parent (they share a token prefix). Key rotation is a next step.

## Registering

These examples use the defaults: the node's home is `~/.sameroot`, the memory key is
`~/.sameroot/memory.key`, and `sameroot-mcp` is on `PATH`. If you use another home,
add `SAMEROOT_HOME` to the environment. Give each agent its own name in
`SAMEROOT_AGENT`. Replace `<db>` with the database id or a prefix of it.

Claude Code (user scope):

```bash
claude mcp add --scope user sameroot -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=claude \
  -- "$(command -v sameroot-mcp)"
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.sameroot]
command = "sameroot-mcp"    # or an absolute path, e.g. "/home/<user>/.local/bin/sameroot-mcp"
env = { SAMEROOT_DB = "<db>", SAMEROOT_AGENT = "codex" }
```

Antigravity CLI (`agy`):

```bash
agy mcp add -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=agy sameroot "$(command -v sameroot-mcp)"
```

(Flags go before the name; `agy mcp list` shows it.)

Each agent machine needs a running node of the database. The node's device must be
delegated by the owner (`sameroot owner delegate` / `sameroot cert add`), so that all
devices write into the owner's subspace and `memory_get` finds the same keys.
