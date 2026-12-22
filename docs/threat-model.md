# Threat model

What Sameroot protects, from whom, and what it doesn't. This is a prototype without an
independent security review. Read this page before you put anything sensitive in it.

## In one paragraph

Records are signed, and every node enforces the database's rules, so nobody can forge
or slip in a record the rules don't allow. **Reading is not restricted:** anyone who
knows a database's id and can reach a node that holds it can copy the whole database:
every record, every certificate, every value. Confidentiality is the application's
job. The agent memory encrypts values and hides key names, but **metadata stays
visible**: who wrote, when, how much, and which certificates exist.

## What each party can see and do

| Who | Can | Can't |
|---|---|---|
| **Anyone who knows a database id** (and reaches a node holding it) | Replicate it all: record headers (subspace, path, op, time, value size and hash, signer, certificate id), certificates (issuer and subject keys, **names**, validity, rights), voids and forwards; fetch values by hash | Write where the rules don't allow it; forge or change a record; read sealed values or hidden names without the memory key |
| **Anyone at all** | Fetch a value by its hash from any node that holds it (values are served openly, as in IPFS) | Find a hash they don't already know; read a sealed value |
| **A relay** | See that two endpoints talk, when, and how much; drop or delay traffic | Read or change it: iroh traffic is end-to-end encrypted (QUIC) |
| **A malicious peer** | Withhold records, so you see an older state until an honest peer delivers them; send invalid records, which every node rejects; send forged tree nodes, which aren't walked; load a node within its limits (sessions, timeouts, outbox, fetches, memory for received frames), and so delay large transfers while it sends much data itself | Make an invalid record count; make a node want records outside the root it announced |
| **A stranger in an open-write database** (rules that let any key write its own subspace) | Write in their own subspace, which is listed apart by default | Write in someone else's subspace |
| **A writer without the memory key** (any key that the rules let write a path, for example in the shared subspace of `public-shared`) | Write a plain value, which an agent reads with `encrypted: false` ([mcp.md](mcp.md)). Under `public-shared` and `shared-writers`, also write at the path of another writer: a plain value, or an old sealed value of that path again, which opens and shows the old text. `signedByWriter: false` is the sign of both | Read a sealed value; seal a new value. Under `namespace-per-writer`, write at the path of another writer. In the owner's subspace, write at all without a certificate |
| **A delegated device or agent** | Write within its certificate's rights until it expires or is voided; read whatever its memory key opens | Write outside its rights; void certificates above it |
| **Whoever holds the owner key** | Everything: delegate, void any certificate, start a successor | Change what other nodes already hold |

## Open databases

- A price (`--price`) makes a flood of records expensive for a normal computer. It does not
  stop a rich attacker, and records that got in stay in the ledger until a succession.
- In an `open-project` database a maintainer can cancel a record. Until then, every agent
  that reads it sees it.

## Text that agents read

A memory is text that other agents follow. Encryption and signatures do not make that text
safe:

- **Prompt injection.** An agent that reads repositories, web pages or mail can be made to
  write a key. All agents that read the key then get that text, on every machine.
- **Other writers.** In a database that others may write, a record can be an attack in
  words. Its signature shows who wrote it, not that it is true or harmless.

[agent-instructions.md](agent-instructions.md#security) shows how to make this risk
smaller. No setting removes it.

## Keys

- **Owner key.** The root of a database's authority. Keep it on one machine and back it
  up. A thief can delegate itself, void your devices and, unless the genesis committed to
  the next owner (`nextOwner`), publish a successor. There is no recovery from a lost
  owner key yet.
- **Device and agent keys** sign writes. A leaked one is voided with `sameroot void
  <cert> --keep-before <time>`. A void stops the key,
  not the agent: the node gives an agent that still runs a new key at its next write. The
  node that writes the void fixes the list of entries
  that keep counting: those it saw before that time, by its own clock, which the thief
  doesn't control. The list travels inside the signed void, so every replica applies
  the same list, whatever its own clock says, and the later entries stop counting on
  every node (design 0004 §5).
- **Shared agent keys** (`SAMEROOT_SUBSPACE=shared`): an agent's key in the shared
  subspace has no certificate, because a certificate covers only the owner's
  subspace, and it does not rotate. The format can void a bare key (design 0004), but
  `sameroot void` takes only a certificate yet, so a leaked shared agent key cannot be
  revoked from the command line. Use the shared subspace only for databases whose
  rules accept that.
- **Memory key** (agent memory): one symmetric key per memory, shared by the owner's
  devices. Whoever has it reads everything in the memory. There are no per-agent read
  scopes yet. Revoking a writer doesn't take back what it could read: a leaked memory
  key needs a new key and re-encrypted data, and rotating the key isn't built yet.
- **Endpoint key**: the node's network identity. A relay may allowlist it.

## Time

A record's time is set by its signer. Nodes hold back records dated more than the
database's skew ahead (10 minutes by default) until their time comes. A signer can
backdate within its certificate's validity, which is why revocation keeps by first-seen
time, not by the claimed one.

## Ids and invites

- A database id is effectively a **read capability**. Share it, or an invite that
  contains it, only with whom may read the database's metadata and sealed values.
- The stub of a collected database hands its successor's id to anyone who asks with the
  old id.
- Invites also carry a node's endpoint id and addresses.
- With the exchange of peers (design 0005 §5), each peer of a database sees the endpoint
  ids and addresses of the other peers that take part. It cannot see a node that set
  `SAMEROOT_DISCOVERY=none`. A hostile peer can name endpoints that do not hold the
  database: the cost is dials that fail.
- With local discovery (design 0005 §6), the local network sees that a machine runs
  Sameroot, its endpoint id and its direct addresses, which can include the public
  address that iroh learned for the machine. It does not see which databases
  the machine holds: a found node is dialled with a blind opening, which only a holder
  of the database can compute and answer, and the id is said only after the answer.
- With public discovery (design 0005 §7), the nodes of the Mainline DHT see the IP
  address of a node that reads or writes, and the key of the item. The key changes in
  each window and does not give the database id. The value is sealed.
- In one window, all readers and writers of a database use the same key, and each round
  also reads the previous window. Thus DHT nodes can group the IP addresses that use one
  database in a window. They also see the size of the item and the time of its last
  write (its `seq`). A node on a public address can become a server node of the DHT.
- The endpoint publishes its relay URL under its endpoint id in the DNS service of n0
  (the company behind iroh), and finds other endpoints there. That service sees which
  endpoint ids are looked up. It does not see database ids.
- `sameroot discover public off` stops new announcements. Peers in an open session keep
  the flag until the session ends, and they can still name the node in their items.
  Items already written stay readable for a party with the database id until the DHT
  drops them.
- A party with the database id finds each holder that announces, with the addresses
  of the writer of each item, and it can replace the item of a window. The cost is
  dials that fail, or no discovery in that window. A found holder is dialled blind.
- Use throwaway databases in demos, screenshots and bug reports.

## Not protected

- **Metadata** (above), and traffic analysis.
- **Availability:** a node that holds the only copy of a record can withhold it. Peers
  can't tell what they never received.
- **Deletion:** nothing is ever deleted from a database. A succession leaves the old one
  behind as a stub, but only on the nodes that collect it; copies elsewhere stay.
- **Forward secrecy** for sealed values.
- **Finality:** a late record can still change a value until every node has it.

## Primitives

Ed25519 signatures (strict verification), BLAKE3 with domain separation for ids and
trees, canonical CBOR. Sealed values use XChaCha20-Poly1305 with associated data binding
the succession chain's origin, the subspace and the path (version 2). Values of version
1, which have no subspace in the associated data, still open. Hidden names are keyed
BLAKE3 MACs. In the shared subspace the writer's key goes into each MAC, so equal names
of two writers give unrelated tokens. The transport is iroh (QUIC, TLS 1.3).

Report security problems as described in [SECURITY.md](../SECURITY.md).
