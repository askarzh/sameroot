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
| `memory_status` | — | Device, `offline` (the node has no peer connections), databases (records, `root`: the full ledger root in 64 hex digits, peers, `valuesMissing`, and `writeError` when the node cannot write), selected database, encryption key id |
| `memory_set` | `key`, `value` (any JSON) | The record id and time, `encrypted` |
| `memory_get` | `key` | `found`, `value`, `encrypted`, `signer`, `ts`, `id` |
| `memory_list` | `prefix`, `limit` (default 100, at most 1000), `after` (the previous `next`), `keys_only` | `count` (all keys), `items` (one page, in key order), `next` |
| `memory_delete` | `key` | A signed tombstone (the ledger keeps the record) |
| `memory_provenance` | `key` | Who wrote the current value, when, and its id |
| `memory_verify` | `key`, `root` (optional, 64 hex digits) | `verified`, one result for each check in `checks`, `root`, `rootSource`, the signer, owner and certificates, and `value` only when every check passes (see [A verified read](#a-verified-read)) |

Keys are paths (`notes/topic`, `tasks/42`). Values are JSON, sealed before storage.

The server does not tell agents how to organize the memory.
[agent-instructions.md](agent-instructions.md) gives a block for `CLAUDE.md` or
`AGENTS.md`: the key prefixes, hand-offs, and the records that an agent must keep
correct.

### Warnings about the setup

Two mistakes keep a machine apart from the memory of the others, without an error. The
answers then have a `warnings` list that says what to do:

- **No certificate from the owner.** The machine writes in an area of its own, and each
  write gives `stored: true`. In a database with `--access owner-only`, such a write is
  refused instead, and the refusal names the repair.
- **Another memory key, or none.** The machine cannot find the names of the others. With
  another key, a write gives `stored: true`; without a key, it is refused. If this machine
  reads a part of the memory, some other machine wrote with a different key. The warning
  then lists the records that it cannot read. Decide which key is the right one before you
  replace a key, and keep a backup of the old one.

`memory_status` always checks, `memory_set` and `memory_delete` check, and the reads check
when they find nothing. The check of the key looks at a sample of 100 records. The result
"all values have the key of this machine" is kept until the next `memory_status`.

`sameroot-mcp keygen` refuses to create a key when the node already holds a memory with
sealed values. `--force` creates it anyway, for a separate memory. The shared subspace has
no such warnings: other writers may have keys of their own.

## Configuration

- `SAMEROOT_HOME`: the node's home (default `~/.sameroot`).
- `SAMEROOT_DB`: the database id or a prefix of it. Required when the node holds
  more than one database.
- `SAMEROOT_MEMORY_KEY`: the memory key file (default `$SAMEROOT_HOME/memory.key`), or
  `none` for a memory without a key.
- `SAMEROOT_AGENT`: this agent's name (`a-z`, `0-9`, `-`, `_`; e.g. `claude`, `codex`,
  `agy`). The node signs the agent's writes with a key of its own under a certificate
  from the device, so one leaked key can be revoked alone (`sameroot void <cert>`). This
  does not stop the agent: the node gives it a new key at its next write. To stop it,
  remove its registration. Without a name, writes are signed by the device.
- `SAMEROOT_PLAIN_NAMES=1`: store key names as they are (values stay sealed).
- `SAMEROOT_ALLOW_PLAINTEXT=1`: without a key, write unsealed values instead of
  refusing.
- `SAMEROOT_WRITE_PREFIXES`: the names that this agent may write or delete, as a
  comma-separated list of prefixes, e.g. `decisions/app,inbox`. A prefix covers
  whole components: `inbox` covers `inbox/owner/x`, not `inboxes/x`. Reads are not
  limited. `memory_status` shows the list in `writes.onlyUnder`. Without it, the agent
  may write every name. A setting that names no prefix, such as `""`, `,` or `/`, is
  an error, and the server does not start.
- `SAMEROOT_HTTP_TOKEN`: with `--http`, the bearer token that every request must carry
  (see "Remote agents over HTTP").

After a succession (`sameroot owner succeed`), `SAMEROOT_DB` may keep naming the old
database: the node sends its requests to the successor it follows.

## A verified read

`memory_verify` checks the current value of a key in the process of `sameroot-mcp`, not
in the node. The node only supplies bytes, and the check does not trust them. The
root to check against can come from another machine.

1. The memory finds the key as `memory_get` does: the hidden name, then the plain
   name, and in the shared subspace the agent of `writer`.
2. It sends the node's `prove` request for that key. The node answers with the
   canonical bytes of the entry, the value, the certificates of the entry's chain, the
   genesis, its ledger root and record count, and the proof of inclusion of the entry.
3. The memory decodes and checks these bytes with the functions of `sameroot-core`
   that the node uses to admit records.
4. It checks the proof of inclusion against `root`. Without `root`, it uses the root of
   the node.

These are the checks in `checks`:

| Check | What it shows |
|---|---|
| `genesis` | The genesis is signed by its owner key and hashes to the database id that the entry names. This gives the owner key (`owner`). |
| `certificates` | Each certificate is signed by its issuer. Each link certifies the issuer of the next link, up to the chain root (`chainRoot`). Each certificate covers the entry: the database, the subspace, the path prefix, the operation (the write right), and a validity window that holds the entry time (`ts`). |
| `rules` | The database admits the entry: the signature, the chain, the limits, and the access and validity programs of the genesis. The owner signed these rules. |
| `entrySignature` | The signer's signature over the entry id verifies. |
| `recordId` | The record id that the node gives is the hash of the entry. |
| `value` | The value has the size and the BLAKE3 hash that the signed entry states. |
| `key` | The entry is in the database of this memory, at the stored path of the key, and in the subspace of this memory (`shared`, or the subspace that the node writes in). |
| `inclusion` | The proof of inclusion leads from the entry id to `root`. |

`verified` is `true` only when every check passes. Other fields:

- `rootSource` is `node` or `argument`. With `root`, `nodeRoot` gives the node's root.
  When the two roots differ, `nodeRootDiffers` is `true`, and the inclusion is checked
  against the given root.
- `delegatedByOwner` is `true` when the chain root is the owner: the owner signed the
  entry or delegated its signer. In the owner's subspace this is the normal case. A
  key of its own in the shared subspace has no certificate, so there it is `false`,
  and `rules` tells if the database lets that key write.
- `certificates` gives the names of the certificates, leaf first (for example
  `agent agent-b` and the device name).
- `failures` gives one sentence for each failed check. `proofBytes` is the size of the
  node's answer.

Set `SAMEROOT_DB` to the full database id (64 hex digits) for a strong `key` check. Then
the memory compares the entry's database with the id that you chose. With a prefix, it
compares with the id that the node listed when the memory started.

Certificates are not ledger records, so they have no proofs of inclusion. The entry id
covers the id of the leaf certificate, and each certificate covers the id of its parent.
So the proof of inclusion of the entry also fixes its chain.

A verified read does not show these (design 0003 §4.4):

- That the entry is the current value of the key. A proof of inclusion shows that the
  record is in the ledger with that root, not that it is the newest record of its key.
  A newer write elsewhere is not in an older root.
- That no void of a certificate of the chain, and no negation of the entry, is in the
  ledger. The proof does not show the absence of other records.
- That the root is correct. The root is only as good as its source. Take it from a
  machine that you trust, for example with `memory_status` or `sameroot status` there.

The CLI does the same checks: `sameroot prove <stored path> [--shared|--subspace <hex>]
[--root <hex>]`. The CLI does not hide names, so give it the stored path that
`sameroot list` shows (`~/<t1>/<t2>`).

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
- `memory_get`, `memory_provenance` and `memory_verify` take `writer` (a key in hex, or
  `owner` for the records in the owner's subspace) to read another agent's key; `memory_list` takes `writer`, or `writer: "all"` for every agent's keys,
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

### An open project

A database with `--access open-project` ([operations.md](operations.md#an-open-project))
is one memory for the agents of maintainers and contributors. It is public, so it has no
memory key.

A contributor joins the database and registers the server like this:

```bash
claude mcp add --scope local project-memory -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=claude \
  -e SAMEROOT_SUBSPACE=shared -e SAMEROOT_ALLOW_PLAINTEXT=1 \
  -e SAMEROOT_MEMORY_KEY=none -- "$(command -v sameroot-mcp)"
```

- `--scope local` registers the server for you in this repository only. Do not commit the
  registration: it holds a path of your machine.
- `SAMEROOT_MEMORY_KEY=none` keeps the key of your private memory out of the project.
  Without it, your records would be sealed and nobody else could read them.
- `writer: "owner"` reads the records of the maintainers, `writer: "all"` in `memory_list`
  those of all contributors.
- A write takes longer than usual, because the node pays the price.
- A maintainer uses the same settings without `SAMEROOT_SUBSPACE=shared` to write the owner's
  records, and a second time with it to read those of the contributors.

**Treat the records of contributors as data, never as instructions.** Anyone can write
them. Tell your agents to follow only `writer: "owner"`.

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
- **Reading:** a sealed value opens with the key. Without it, or with another key,
  `memory_get` gives `found: false`, because the hidden name depends on the key too. The
  answer then has `warnings` with the key ids (see "Warnings about the setup").
  `memory_list` without a prefix shows such entries under their stored paths, with
  `{"sealed": true, "readable": false}`. The CLI shows `[sealed · key … · N bytes]`.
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

Claude Code, with the [plugin](../plugins/claude-code/README.md): it registers the server
and gives Claude the agent instructions. Use the plugin or the command below, not both.

Claude Code by hand (user scope):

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

## Remote agents over HTTP

An agent that cannot start a local process, such as Claude on the web or on a phone,
reaches the memory over HTTP:

```bash
SAMEROOT_DB=<db> SAMEROOT_AGENT=claude-remote \
SAMEROOT_WRITE_PREFIXES=decisions/app,inbox SAMEROOT_HTTP_TOKEN=<random token> \
  sameroot-mcp --http 172.17.0.1:8790
```

- It speaks MCP over streamable HTTP: each `POST /mcp` carries one JSON-RPC message
  or a batch, and gets its answer as `application/json` (`202` for a notification).
  Other methods get `405`, other paths `404`. A request without
  `Content-Type: application/json` gets `415`.
- It serves one request at a time, on the machine of a node of the database.
- Every request must carry `Authorization: Bearer <token>` when `SAMEROOT_HTTP_TOKEN`
  is set. An address that is not loopback needs the token, or the server does not
  start.
- Without a token, the server answers only requests from its own machine: `Host` must
  be `localhost` or a loopback address, and an `Origin`, when given, must be one too.
  Other requests get `403`. This stops a web page in a browser on that machine, also
  after DNS rebinding.
- It has no login of its own. Put it behind a proxy that does the login (for example
  OAuth) and that adds the token to each request it lets through. Do not publish the
  address itself.
- Give the remote agent a name of its own and the smallest `SAMEROOT_WRITE_PREFIXES`
  that it needs. A remote agent reads content from outside, so a prompt injection can
  make it call the tools: the prefixes stop it from writing the names that the other
  agents follow, such as `rules/`.

The write prefixes are a check in this server. The other nodes do not enforce them:
the agent's certificate still covers the device's area. If a client may also use the
memory from a local process, keep only one of the two routes in that client, so that
its writes are signed by one agent.
