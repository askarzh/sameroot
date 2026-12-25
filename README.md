# Sameroot

**Shared memory for your devices and AI agents, kept like a ledger. Every node holds
the same signed records, and one fingerprint (a Merkle root) shows they match. No
central server, no blockchain.**

Sameroot is a peer-to-peer database platform. Each database is a set of signed
records that every participant keeps a copy of. Rules fixed when the database is
created say who may write what, and every node enforces them. The current value of a
key is computed from the records. The first application is a shared memory for AI
agents: Claude Code, Codex and Antigravity on different machines read and write one
memory, encrypted with the owner's key. The name says the idea: nodes with the same
root hold the same memory.

> **Experimental: try it, break it, and [tell us](https://github.com/askarzh/sameroot/issues)
> what fails.** A working prototype. The author's agents (Claude Code, Codex,
> Antigravity) use it for the notes of real projects. An earlier trial also ran through a
> relay from a network that allows only TCP 443. It has had no independent security
> review. The format isn't frozen: an upgrade may need new databases. Anyone who knows a
> database's id can read its metadata; see the [threat model](docs/threat-model.md).
>
> The code is written largely with AI coding agents. The author decides the concept and
> the design, and other models review it.

![Three live nodes, one fingerprint: a node offline and catching up, agents with keys of their own, a leaked key revoked, and a succession](docs/media/ledger-demo.gif)

[MP4](docs/media/ledger-demo.mp4) · 2 min, recorded on the live mesh. The colour of
each card is its node's fingerprint, so the same colour means the same records.
1. Writes from three machines arrive everywhere.
2. A node goes offline and catches up in about 6 s.
3. Two agents write with keys of their own.
4. One agent's key leaks and is revoked: its later writes lose their effect, and its
   earlier note comes back.
5. The owner starts a successor that carries the state and renews every device's
   certificate. The nodes follow on their own, and the old database shrinks to a stub.

## Quick start: one machine, one agent

**With Claude Code, the plugin does these steps with you.** Type in a session:

```
/plugin marketplace add askarzh/sameroot
/plugin install sameroot@sameroot
/reload-plugins
/sameroot:setup
```

Claude explains each step before it does it. The setup installs the binaries, starts the
node as a service, and creates the memory or joins the one of another machine. The plugin
also gives Claude the rules for the use of the memory.
[Its README](plugins/claude-code/README.md) shows what it changes on your machine.

The steps by hand, for any agent:

1. **Install the binaries and start the node.** Set `VERSION` to the tag of the
   [latest release](https://github.com/askarzh/sameroot/releases), and `TARGET` to your
   platform: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, or
   `aarch64-apple-darwin` (macOS on Apple Silicon). If `shasum` is missing, use
   `sha256sum`.

   ```bash
   VERSION=v0.3.0
   TARGET=x86_64-unknown-linux-gnu
   ARCHIVE=sameroot-$VERSION-$TARGET.tar.gz
   curl -fLO https://github.com/askarzh/sameroot/releases/download/$VERSION/$ARCHIVE
   curl -fLO https://github.com/askarzh/sameroot/releases/download/$VERSION/$ARCHIVE.sha256
   shasum -a 256 -c $ARCHIVE.sha256
   tar -xzf $ARCHIVE
   mkdir -p ~/.local/bin
   cp sameroot-$VERSION-$TARGET/sameroot sameroot-$VERSION-$TARGET/samerootd \
      sameroot-$VERSION-$TARGET/sameroot-mcp ~/.local/bin/
   export PATH="$HOME/.local/bin:$PATH"

   samerootd 2>>/tmp/samerootd.log &
   until sameroot status >/dev/null 2>&1; do sleep 1; done
   ```

   The log of the node goes to `/tmp/samerootd.log`.

   Or build them from source (Rust 1.91 or later):
   `cargo build --release -p samerootd -p sameroot -p sameroot-mcp`, then
   `export PATH="$PWD/target/release:$PATH"`.

2. **Create the memory:** the owner key, the database and the memory key.

   ```bash
   sameroot owner init
   sameroot owner create-db memory --access owner-only
   sameroot-mcp keygen
   ```

   The line `database <db>` gives the full database id for the next step. Keep a backup of
   both keys, `~/.sameroot-owner/owner.key` and `~/.sameroot/memory.key`. Nobody can
   recover them for you.

3. **Register it in your agent.** For Claude Code:

   ```bash
   claude mcp add --scope user sameroot -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=claude \
     -- "$(command -v sameroot-mcp)"
   ```

   [docs/mcp.md](docs/mcp.md#registering) shows Codex and Antigravity.

4. **Tell the agent to use the memory.** Copy the block in
   [docs/agent-instructions.md](docs/agent-instructions.md#the-block) into
   `~/.claude/CLAUDE.md`. Do not skip this step: without the block, an agent stores
   notes but often does not look for them.

5. **Try it.** In a new session, say: "Remember for all my projects: the staging
   database is on port 5433." Start another session and ask: "Which port has the staging
   database?"

`sameroot status` shows the node, the database and its fingerprint. The node must run
while the agent works; [docs/operations.md](docs/operations.md) shows it as a service.

## Two machines

Machine A is the one of the quick start. On machine B, do step 1 (install and start).
Then:

1. On A, print an invite: `sameroot invite`.
2. On B, join with the whole invite that A printed:

   ```bash
   sameroot join 'sameroot:join?v=1&db=…&id=…'
   until sameroot status | grep -q '^database '; do sleep 1; done
   sameroot status
   ```

   `status` shows the same root as on A. The line `device <key>` gives the device key of
   B.

3. On A, give B the right to write, and copy the memory key. Do not run `keygen` on B:
   a second key splits the memory.

   ```bash
   sameroot owner delegate <db> <device key of B> --name b
   scp -p ~/.sameroot/memory.key B:.sameroot/memory.key
   ```

4. On B, install the certificate that `delegate` printed, and compare the memory key:

   ```bash
   sameroot cert add <certificate>
   sameroot-mcp key-id
   ```

   The answer of `cert add` says "this node now writes under it". `key-id` gives the same
   id as on A.

5. On B, do steps 3 and 4 of the quick start, with an agent name for that machine, for
   example `SAMEROOT_AGENT=claude-b`.

If B cannot see the notes of A, call `memory_status` on B (v0.2.5 or later). Its `warnings`
name a missing certificate or a different memory key, and the repair.

A third machine joins with an invite from A or B. The nodes then tell each other their
peers, so each machine syncs with each other one, also while A is offline.

With `SAMEROOT_AGENT` each agent signs with a key of its own, so you can revoke one
leaked key without the others. This does not stop an agent on your machine: the node
gives it a new key at its next write. To stop an agent, remove its MCP registration.

[docs/operations.md](docs/operations.md) covers the rest:
- running more devices;
- revoking a lost device or a leaked agent key;
- moving to a successor database and collecting the old one;
- relays and services.

`scripts/milestone-local.sh` runs a two-node scenario on one machine from source.

## How it works

- **A database is a set of signed records, not a chain.** A blockchain keeps records
  in one agreed order, each block linked to the one before. Here a record is simply
  in the set or not, and the order it arrived in doesn't matter. Nodes don't vote or
  mine: they only have to end up with the same set.
- **One fingerprint shows that two nodes match.** Each node computes a short
  fingerprint of everything it holds: the root of a Merkle tree over the records.
  The same fingerprint means the same records. When fingerprints differ, the nodes
  compare the tree branch by branch and fetch only what is missing, so a node that
  was offline catches up in seconds instead of replaying a history.
- **Rules every node enforces.** The database's genesis fixes who may write where
  (`access`), what a valid record is (`validity`), and how the current state is
  computed (`resolution`, e.g. last writer wins). A record that breaks the rules is
  refused by every node, so nodes don't have to trust each other.
- **Nothing is rewritten.** A delete, a negation (undo one write) or a revocation (a
  leaked key) is a new record, and the state is computed from all of them. A database
  that has grown too long is replaced by a successor that carries the current state,
  and the old one shrinks to a small stub that points to it.

Records travel over [iroh](https://iroh.computer) (QUIC, with NAT traversal and
relays). Values travel separately, by their hash, through
[iroh-blobs](https://github.com/n0-computer/iroh-blobs). The platform itself is open:
any node serves what it holds to anyone who knows the database id. Privacy belongs to
the application, so the agent memory encrypts its values and hides its key names.

### Why not git, a CRDT or Syncthing?

- **Git** keeps a chain of commits, and merging is a person's job; in practice there
  is a central remote.
- **Syncthing** copies files, with no rules about who may write what.
- **A CRDT** is the closest relative: the ledger is a grow-only set that converges on
  its own. Sameroot combines it with:
  - a signature on every record;
  - rules for writing that every replica enforces;
  - a fingerprint that proves two replicas hold the same set, with short proofs that
    a record is in it.

### Compared with iroh-docs and HiveMind

Two projects are near to this one. The comparison uses their public documentation and
source of December 2026. If a line is wrong, please open an issue.

**[iroh-docs](https://github.com/n0-computer/iroh-docs)** is the nearest relative of the
database. It is a Rust library for key-value documents. It also signs each entry, syncs
by comparing fingerprints, and uses iroh and iroh-blobs.

| | iroh-docs | Sameroot |
|---|---|---|
| Who may write | Whoever holds the secret key of the document | A rule program in the genesis decides. The owner certifies each device, and one key can be revoked |
| What is kept | The newest entry of each author and key. A newer entry removes the older ones of the same author under its key prefix | Every signed record. A revocation can bring back the value from before a leak |
| How two copies compare | Fingerprints of ranges, exchanged in a sync session | One Merkle root for the whole set, and a proof for one record that another process can check |
| Form | A library to build on, by the authors of iroh | A node, a command-line tool and an MCP server; much younger |
| Growth | Replaced entries go away | The ledger grows until the owner starts a successor |

[Willow](https://willowprotocol.org), a specification with the same roots, has finer
capabilities, for reading too, and newer entries replace older ones.

**[HiveMind](https://github.com/projectmentor/hive-mind)** is the nearest relative of the
agent memory. It also gives agents on several machines one signed, append-only memory
with no central server, works offline, and has an MCP server.

| | HiveMind | Sameroot |
|---|---|---|
| Network | Tailscale, a private network between the devices | Direct connections over the internet, or a relay that forwards encrypted traffic. No VPN |
| Who signs | Each device | Each device, and each agent with a key of its own |
| Who may read | Devices on your Tailscale network. With `hv sync auth enforce` (not the default), only devices that the owner admitted | Anyone who knows the database id gets the records. The memory encrypts its values and hides its key names |
| Encryption of the memory | Described for secrets (capsules) | Every value, with the owner's memory key |
| What decides a value | Confidence from independent agreement, and the reader sees disagreement | The rule of the database, for example the newest write |
| Finding a note | Full-text search | By key and by prefix. No search yet |
| Setup | An install script and a one-line invite | More steps by hand |
| Losing the owner key | Backup or escrow in the hive. If the owner turned elections on before, admitted devices can elect a new owner | Your own backup only. No recovery yet |
| License | AGPL-3.0 | MIT |

HiveMind is the better choice for a memory with search and trust scores between your own
devices on Tailscale. Sameroot is a database with rules that each database chooses; the
agent memory is its first application.

## What it is not

- **No transactions, no global order, no finality.** A late record can still change a
  value until every node has it. Every node then computes the same result, but there
  is no moment when a write is final. That suits shared knowledge, memory and
  coordination; it doesn't suit money or unique names.
- **Metadata is public.** Values are encrypted by the application. Signer keys,
  timestamps and value sizes are visible to anyone who holds the database. Key names
  are visible too, unless the application hides them, as the agent memory does.
- **Revoking a key stops its writes from counting.** It doesn't take back what the
  holder could already read. A leaked memory key means re-encrypting under a new one,
  and key rotation at succession isn't built yet.
- **A shared text is not a safe text.** Agents follow what they read. An agent that was
  tricked by a web page (prompt injection) can write a record, and the other agents then
  read it. Signatures show who wrote it, not that it is harmless
  ([threat model](docs/threat-model.md#text-that-agents-read)).
- **A prototype:**
  - one implementation;
  - a specification still in outline;
  - a format that may change before it's frozen;
  - release binaries for Linux (x86-64, arm64) and macOS (Apple Silicon), or a build
    from source; tested on Linux (x86-64 and arm64) and macOS.

## Demonstrations

Three demonstrations on three machines, A, B and C, with the release binaries. Each
machine needs internet access. When two nodes cannot connect directly, they connect
through n0's public relays.

- Use a throwaway database, and machines (or virtual machines) where you can delete
  `~/.sameroot` afterwards.
- Use the same release on every machine.
- Use v0.2.1 or later: it has `sameroot offline` (demonstration 2) and public
  discovery.
- The commands have comments (`# …`). If you paste them into zsh, the default shell of
  macOS, run `setopt interactivecomments` first.
- The agent steps use Claude Code. Any MCP client works; [docs/mcp.md](docs/mcp.md)
  shows Codex and Antigravity.

On each machine, install the binaries and start the node: step 1 of the
[quick start](#quick-start-one-machine-one-agent).

### 1. Agents on three machines share one memory, with no centre

1. On A, create the owner key, the database and the memory key:

   ```bash
   sameroot owner init
   sameroot owner create-db demo --access owner-only   # "database <db>" gives the full id
   sameroot invite                 # sameroot:join?v=1&db=…&id=…: give it to B and C
   sameroot-mcp keygen             # the memory key, in ~/.sameroot/memory.key
   ```

2. On B and on C, join with A's invite, and wait until `status` lists the database:

   ```bash
   sameroot join 'sameroot:join?v=1&db=…&id=…'
   until sameroot status | grep -q '^database '; do sleep 1; done
   sameroot status | grep '^device'   # this machine's device key
   ```

3. On A, delegate B and C, and copy the memory key to them:

   ```bash
   sameroot owner delegate <db> <device key of B> --name b   # prints a certificate for B
   sameroot owner delegate <db> <device key of C> --name c   # prints a certificate for C
   scp -p ~/.sameroot/memory.key B:.sameroot/memory.key
   scp -p ~/.sameroot/memory.key C:.sameroot/memory.key
   ```

4. On B and on C, install the certificate of that machine, and check the memory key:

   ```bash
   sameroot cert add <certificate>
   sameroot-mcp key-id             # the same id on A, B and C
   ```

5. On each machine, register the memory with an agent name of its own (`agent-a`,
   `agent-b`, `agent-c`):

   ```bash
   AGENT=agent-b                   # agent-a on A, agent-c on C
   claude mcp add --scope user sameroot -e SAMEROOT_DB=<db> -e SAMEROOT_AGENT=$AGENT \
     -- "$(command -v sameroot-mcp)"
   ```

   Then start a new Claude Code session on that machine, so that it loads the server.
   `/mcp` lists `sameroot`, and `memory_status` shows the key id of step 4.

6. On B, wait until B has a session with A and with C. B knows C only because A told
   it (`exchange`):

   ```bash
   until sameroot status | grep -q '2 peer session'; do sleep 1; done
   sameroot status                 # "2 peer session(s)", and a "known:" line with "exchange"
   ```

7. On A, stop the node: `pkill -x samerootd`. Now there is no machine in the middle.
8. In Claude Code on B, ask: "Use memory_set to store `demo/greeting` with the value
   `hello from B`."
9. In Claude Code on C, ask: "Use memory_get to read `demo/greeting`, then
   memory_provenance for it." The value is `hello from B`. The provenance gives the
   signer (the key of agent-b, in hex; `sameroot certs` on B shows it as the subject of
   agent-b's certificate) and the time of the write.
10. On B and on C, run `sameroot status`. The `state` of the database is the same on
    both machines.
11. On A, start the node again (`samerootd 2>>/tmp/samerootd.log &`). Within about
    15 s, `sameroot status` on A shows the same `state` as B and C, and `sameroot list` on A
    shows the new record, sealed: `[sealed · key … · N bytes]`.

### 2. Two agents write apart, then agree

This demonstration uses the mesh of demonstration 1, with all three nodes running. It
needs `sameroot offline` (v0.2.1 or later). The clocks of the machines must be
correct, because the newest write wins.

1. On B, take the node apart:

   ```bash
   sameroot offline on
   sameroot status                 # an "offline" line and "0 peer session(s)"
   ```

2. In Claude Code on B, ask: "Use memory_set to store `demo/from-b` with the value
   `written on B`, and `demo/shared` with the value `B`."
3. Then, in Claude Code on A, ask: "Use memory_set to store `demo/from-a` with the
   value `written on A`, and `demo/shared` with the value `A`." A writes `demo/shared`
   later than B.
4. On A and on B, run `sameroot status`. The `state` is different on the two machines.
5. On B, connect again: `sameroot offline off`.
6. Within about 15 s, `sameroot status` on A and on B shows one `state`. Ask the agent
   on each machine to read `demo/from-a`, `demo/from-b` and `demo/shared` with
   memory_get. Both machines have both keys, and `demo/shared` is `A` on both. The
   rule of the database is `lww` (the `rules:` line of `status`): the newest write
   wins.

### 3. An agent checks the proof

This demonstration uses the mesh of demonstration 1 and its key `demo/greeting`. It
needs `memory_verify` and `sameroot prove`, which come after v0.2.2. The agent on C
checks the value in its own process, against the root of B. The node of C only
supplies bytes.

1. On B, show the state:

   ```bash
   sameroot status                 # the "root:" line gives the full ledger root
   ```

   The `root:` line has 64 hex digits. The `state` on the `database` line is its
   first 16 digits. `memory_status` in Claude Code on B gives the same root as `root`.
2. On C, run `sameroot status`. Make sure that the `root:` line is the same as on B.
3. In Claude Code on C, ask: "Use memory_verify for `demo/greeting` with root
   `<the root of B>`." The answer has `verified: true`, `rootSource: "argument"`, and
   `true` for each check in `checks`:
   - `genesis`: the genesis hashes to the database id and gives the owner key;
   - `certificates` and `rules`: the owner delegated B, B delegated agent-b, and the
     rules of the database admit the entry;
   - `entrySignature` and `recordId`: agent-b signed the entry, and its id is its hash;
   - `value` and `key`: the value and the key are the ones that the entry states;
   - `inclusion`: the proof leads from the entry to the root of B.

   `certificates` names agent-b's certificate and B's certificate,
   `delegatedByOwner` is `true`, and `value` is `hello from B`.
4. Ask again with one hex digit of the root changed. Now `verified` is `false`,
   `checks.inclusion` is `false`, `nodeRootDiffers` is `true`, and there is no `value`.
5. On C, the CLI does the same checks. `sameroot list` shows the stored path of the key
   (`~/<t1>/<t2>`, because names are hidden):

   ```bash
   sameroot prove '~/<t1>/<t2>' --root <the root of B>   # "verified  yes"
   ```

A proof of inclusion shows that the record is in the ledger with that root. It does not
show that the record is the newest value of its key. See
[docs/mcp.md](docs/mcp.md#a-verified-read) for what each check shows and does not show.

### Joining with the database id only

With public discovery (v0.2.1 or later), a machine joins with the database id
only. The holders announce the database in the public BitTorrent Mainline DHT. The
DHT works over UDP: both machines need outbound UDP. On a network without it, join
with a whole invite (`…&id=…`) instead.

```bash
sameroot discover public on                  # on a holder, for example A
sameroot invite --public                     # sameroot:join?v=1&db=<id>
sameroot join 'sameroot:join?v=1&db=<id>'    # on a new machine
until sameroot status | grep -q '^database '; do sleep 5; done
```

While it waits, `sameroot status` on the new machine shows a `joining` line. The DHT
is public and slow, so this can take from seconds to some minutes. To stop waiting,
run `sameroot join --cancel <id>` on the new machine (v0.2.2 or later). Turn public
discovery off again with `sameroot discover public off` on the holder. See
[operations](docs/operations.md#public-discovery) for what the DHT sees.

**Clean up.** On each machine, stop the node (`pkill -x samerootd`), remove the
registration (`claude mcp remove --scope user sameroot`), and delete `~/.sameroot`. On
A, also delete `~/.sameroot-owner`. Do this only on machines where they hold nothing
else.

## What works

- **The ledger** ([design 0003](docs/design/0003-ledger.md)): a 16-ary sparse Merkle
  trie keyed by record id. Proofs of inclusion and of absence are about 700 bytes
  for a million records.
- **A verified read:** `memory_verify` and `sameroot prove` check a value in the
  reader's process: the genesis, the certificate chain, the rules, the signature, and
  a proof of inclusion against a root from another machine.
- **The rules:** `access` and `validity` programs in Sameroot Logic 1 (strict,
  bounded, an error denies), and a resolution rule (`lww`, `earliest`,
  `collection`). Deletion and negation are records. The creator chooses them with
  `owner create-db --access … --resolution …`: each key in its own subspace, the owner
  only, a list of writers, many writers in the shared subspace, each under its own
  name, an open project with maintainers and contributors, or programs of your own
  ([operations](docs/operations.md#the-rules-of-a-database)).
- **Signed records:** Ed25519, canonical CBOR, BLAKE3. Delegation certificates
  connect the owner, devices and agents.
- **Authority and succession** ([design 0004](docs/design/0004-authority-and-succession.md)):
  - per-agent keys;
  - revocation that keeps what a node saw before a leak and drops what came after;
  - a price for strangers: the rules can ask for proof of work, and the node does it for
    its own writes ([operations](docs/operations.md#a-price-for-strangers));
  - a reference index that the ledger root commits to, so that a later version can prove
    the absence of a revocation or a negation without a change of the format;
  - succession: rewrite mode, with nodes following on their own, a late-write inbox,
    and collection down to a stub.
- **Replication** over iroh:
  - fresh records are pushed at once;
  - an offline node catches up by comparing trees, and `sameroot offline on|off` takes a
    running node apart and back;
  - values stream by hash, verified as they arrive, and small ones ride inline.
- **Discovery** ([design 0005](docs/design/0005-discovery.md)): nodes tell each other
  the other holders of a database, so the mesh has no centre; holders in one local
  network find each other with mDNS, and a blind opening keeps the database id from a
  node that does not hold it. With public discovery on, holders announce a database in
  the BitTorrent Mainline DHT under sealed, rotating keys, and a node joins with the
  database id only (`sameroot join sameroot:join?v=1&db=<id>`).
- **Shared memory for agents** ([docs/mcp.md](docs/mcp.md)): an MCP server for
  Claude Code, Codex, Antigravity or any MCP client, with values encrypted and key
  names hidden. With `SAMEROOT_SUBSPACE=shared`, each agent writes under its own name
  in the shared subspace, and the rules of the database apply to each agent.
- **Operations:** systemd user services (a LaunchAgent on macOS works the same way),
  and a relay of our own for networks that allow only TCP 443.

Not yet:
- incremental state: the first read after a write recomputes the state;
- signed snapshots, light-client proof APIs;
- proofs that no revocation or negation of a record exists;
- a repair of late writes at succession: a write that a device made offline before the
  cut, and did not send, is not carried ([operations](docs/operations.md#succession-starting-over-without-the-history)).
  Bring every device online first;
- key rotation at succession, and carrying subspaces other than the owner's;
- a void of a key that has no certificate from the command line: an agent's key in the
  shared subspace cannot be revoked with `sameroot void` yet;
- a frozen specification.

[Measurements](docs/bench/2026-11-11.md) show where the time goes.

## Documentation

| Document | What it is |
|---|---|
| [docs/vision.md](docs/vision.md) | The idea and its principles: the north star for every design |
| [docs/threat-model.md](docs/threat-model.md) | What is protected, from whom, and what isn't |
| [docs/operations.md](docs/operations.md) | Devices, agents, revocation, succession, relays, services |
| [docs/mcp.md](docs/mcp.md) | Shared memory for agents: tools, encryption, hidden names, registration |
| [docs/agent-instructions.md](docs/agent-instructions.md) | A block for the agents' instruction files: key prefixes, hand-offs, records to keep correct |
| [docs/design/0003-ledger.md](docs/design/0003-ledger.md) | The ledger: trie, rules, resolution, replication |
| [docs/design/0004-authority-and-succession.md](docs/design/0004-authority-and-succession.md) | Authority, revocation, proof of work, succession (accepted; §12 lists what is built) |
| [docs/design/0001-architecture.md](docs/design/0001-architecture.md) | The original architecture; amended by 0003 (its §12 lists how) |
| [docs/bench/2026-11-11.md](docs/bench/2026-11-11.md) | Measurements: local benchmarks and the live mesh |
| [spec/](spec/) | The specification of format 1 (outline; the designs are normative meanwhile) |

## Layout

| Crate | What it is |
|---|---|
| [`sameroot-core`](crates/sameroot-core) | Formats, signatures, delegation, Logic 1, the ledger trie, resolution, succession plans: pure, no I/O |
| [`sameroot-store`](crates/sameroot-store) | Storage on redb: the ledger, persisted trie nodes, the derived state |
| [`sameroot-sync`](crates/sameroot-sync) | Replication protocol v5 over any stream; `examples/bench.rs` |
| [`samerootd`](crates/samerootd) | The node: iroh, relays, sessions, values, local RPC |
| [`sameroot`](crates/sameroot) | The command-line tool |
| [`sameroot-seal`](crates/sameroot-seal) | Application-level encryption: sealed values, hidden names |
| [`sameroot-mcp`](crates/sameroot-mcp) | Shared memory for agents: an MCP server over the local node |

| Directory | Contents |
|---|---|
| [`docs/`](docs/) | Vision, designs, operations, measurements, media |
| [`spec/`](spec/) | The specification of format 1 (outline) |
| [`vectors/`](vectors/) | Language-neutral conformance vectors; never regenerated to make a test pass |
| [`deploy/`](deploy/) | The relay deployment |
| [`plugins/`](plugins/) | The Claude Code plugin: the memory tools, the agent instructions and a guided setup |
| [`scripts/`](scripts/) | Local multi-node scenarios, and the check of the plugin |

## Development

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo run --release -p sameroot-sync --example bench   # local measurements
```

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.99.1). The minimum
supported Rust version is 1.91, the one iroh requires.

## Contributing and security

Issues are welcome; discuss before a pull request ([CONTRIBUTING.md](CONTRIBUTING.md)).
Report security problems privately ([SECURITY.md](SECURITY.md)).

## History and license

Sameroot is the Rust successor to the TypeScript
[DenkMitDB](https://github.com/denkmitdb/denkmitdb), under a new name.

MIT — see [LICENSE](LICENSE).
