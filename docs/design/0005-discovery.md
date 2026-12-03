# Design 0005: discovery of the nodes that hold a database

Status: **accepted by the owner** (2026-11-30), with the recommended answer to each
decision in §10. Follows [the vision](../vision.md),
builds on [design 0003](0003-ledger.md) §7 (the replication protocol) and
[design 0004](0004-authority-and-succession.md) §8 (succession). Written by Claude. A
fresh reviewer read it as a builder; its four questions are answered here. A choice that
Claude made is marked **(call)**; §10 lists what the owner decides.

There is no format change. The genesis, the records and the root stay as they are, and
the protocol version stays 5.

## 1. Why

A node learns of a peer in one way today: the invite that it joined with. In version
0.1.1:

- `join` stores the invite in the file `peers`, and the redial loop dials only the peers
  in that file;
- a session that a peer opens is not stored;
- the replication protocol has no message that names other peers.

Thus nodes that joined through one node form a star around it. When that node stops, the
others do not sync, although each of them holds the full ledger and the protocol is
symmetric. An invite also stops working when the node that made it is offline.

The vision says that every node holds the same records and that no node is trusted. The
star is not part of the concept. It comes only from how nodes find each other.

**What iroh gives.** iroh 1.4.1 connects two endpoints through relays and hole punching,
and it finds the address of a known endpoint id ("address lookup"). The node uses the
`N0` preset: it publishes its relay URL under its endpoint id on the DNS server of
Number 0, and it resolves other ids there. iroh does not tell which endpoints hold a
database. That part belongs to the application.

**What the TypeScript version had.** It ran on Helia and libp2p, which give three layers
by default: entry points (a bootstrap list and mDNS), the address of a known peer (the
DHT and delegated routing), and the holders of a content id (provider records in the
DHT). This design gives Sameroot the same three layers.

## 2. Goals

1. A node that holds a database finds the other nodes that hold it, from one entry point
   that works.
2. The stop of one node does not stop the sync between the others.
3. Two holders in one local network find each other with no relay and no internet.
4. With public discovery on, a node that has only the database id finds the holders. An
   invite then works while the node that made it is offline.
5. Discovery adds no trust. A found peer is an untrusted peer: each record from it
   passes the same rules as before (0003 §2).
6. Nodes of version 0.1.1 continue to sync with new nodes.

**Not goals:**

- a directory of databases, or a search for a database by name;
- discovery of a value by its hash outside the holders of the database (0003 §7.1,
  item 6): values come from the peers of the sessions, as today;
- changes to NAT traversal, which iroh does;
- a gossip overlay: Sameroot already has a session with each peer;
- changes to the ledger, the genesis or the root.

**It is a failure, even if it works, when:**

- a party that does not have a database id gets it through discovery. The threat model
  calls the id "effectively a read capability";
- sync depends on a discovery service. When the DHT, the DNS server or mDNS is not
  available, nodes that know each other must sync as they do today;
- nodes cannot find each other without a server that only this project runs;
- discovery data goes into the ledger, where it stays permanently.

## 3. Overview

Each source of peers fills one table: the known peers of a database. The node dials from
that table.

```
        invite (today) ──┐
        exchange (§5) ───┤
        local (§6) ──────┼──► known peers ──► dial ──► session (0003 §7)
        public (§7) ─────┘                     │
                                               └── blind opening for local and public (§4)
```

| Source | Finds | Uses | Default |
|---|---|---|---|
| invite | one peer | a person who passes the invite | as today |
| exchange | the peers of my peers | one open session | on |
| local | holders in the same local network | mDNS | on |
| public | each holder that announces | the Mainline DHT | off, set for each database |

A found peer gets the same session as an invited peer. Only the opening of the session
differs (§4).

## 4. The blind opening

**Today.** The dialler writes the 32 bytes of the database id at the start of the
stream. The acceptor continues when it holds that database, and drops the stream when it
does not.

**The problem.** That is safe with a peer from an invite, because that peer already has
the id. It is not safe with a peer from mDNS or the DHT: an attacker can announce itself
there and receive the id.

**The blind opening.** The dialler writes these 32 bytes instead:

```
open = BLAKE3-derive-key("sameroot 1 open", db ‖ dialler endpoint id ‖ acceptor endpoint id)
```

The acceptor computes the same value for each database that it holds, and it takes the
database that matches. iroh authenticates both endpoint ids, so both sides know them. A
party without the database id cannot compute the value, and it cannot use a value that
it received, because the value is bound to the two endpoints.

**The answer.** The session sends `hello`, which has the plain database id, before it
reads anything from the peer. Thus the dialler must know that the acceptor holds the
database before the session starts. The acceptor that matched writes 32 bytes back:

```
reply = BLAKE3-derive-key("sameroot 1 open reply", db ‖ acceptor endpoint id ‖ dialler endpoint id)
```

The dialler reads the reply, with the same time limit as the opening (10 s), and compares
it. When it matches, the session starts as today. When it does not match, or when the
stream closes, the dialler closes the stream. It has sent no plain id.

Rules:

- An acceptor accepts the two forms: the plain id and the blind value.
- A dialler uses the plain id for a peer from an invite or from the exchange, as today.
  Such a peer can be a node of version 0.1.1.
- A dialler uses only the blind value for a peer from the local network or from the DHT.
  Such a peer is a new node: mDNS finds only nodes with the service name `sameroot`
  (§6), and the DHT item names only nodes that said `pub` (§7.2).
- After the opening and the reply, the session is the same as today. The session code in
  `sameroot-sync` does not change; the node does the opening and the reply before it
  starts the session.

The cost for an acceptor is one hash for each database that it holds, for each stream.

Why the plain id is safe for the exchange: a peer that names another endpoint already has
the id. A hostile peer can make a node send the id to an endpoint of its choice, but it
can also send the id there itself.

## 5. Step 1: the exchange of peers

**In `hello`.** Three optional keys:

- `px`: the sender reads `peers` messages;
- `me`: how to reach the sender: its relay URL and its direct addresses. This is the
  data that an invite carries today **(call)**;
- `pub`: the sender announces this database in the DHT (§7.2).

A node with the exchange off sends none of the three. A node of version 0.1.1 sends none
of them either. A sender cannot tell the two apart, and it does not need to (below).

A node of version 0.1.1 reads `hello` by key, so it ignores the two keys. It ends a
session when it receives a message that it does not know. Thus a node sends `peers` only
to a peer whose `hello` had `px`.

**The message `peers`.** A list of the other endpoints that the sender has an open
session with for this database. Each item has the endpoint id and what that endpoint
said in its `me`. In effect, the sender hands out an invite for each of its peers.

- The list has only peers whose `hello` arrived, had the same database, and had `me`.
  A peer that sent no `me` did not agree to be named, so it is not named. A peer that
  sent no `hello` did not show that it holds the database.
- The sender leaves out the receiver.
- The sender sends the message after `hello`, and again when the list changes, at most
  one time in 10 s **(call)**. A receiver ends the session when two `peers` messages
  come within 5 s, and when a message has more than 32 items.
- A message has at most 32 items **(call)**.
- A named contact replaces a stored one only while this node never had a session with
  that peer. The contact that a peer says itself, in its own session, always replaces
  the stored one.
- A retired database (0004 §8.3) has no exchange.

**The receiver.** It adds each item to the known peers of the database, with the source
`exchange`. It does not trust the list: a wrong item costs one dial that fails.

**The known peers.** A table for each database: endpoint id, relay, addresses, source,
time of the last session. The node keeps it in a file in its home directory, so that it
survives a restart.

- At most 64 entries for each database **(call)**. When the table is full, the entry with
  the oldest session goes.
- The file `peers` with the invites stays as it is. The limit does not remove an invite.
- When a node follows a database to its successor, the known peers go to the successor,
  as the invites do today.

**The dial.** The redial loop dials the invites as today. It also dials known peers
until the database has 8 sessions **(call)**. Above that number the node dials no more
peers, but it accepts sessions.

**What a peer learns.** A node that takes part shows the endpoint ids and the `me` data
of its peers to each of its peers. A setting turns the exchange off for a node (§8). The
node then sends no `px`, no `me` and no `peers`, and it ignores `peers`. Its peers do not
name it.

**The result.** Three new nodes that joined through one node get a session with each
other in approximately one redial period (15 s). The stop of the first node does not stop
the sync. A node of version 0.1.1 is not named, so it stays at the edge of the mesh until
it gets the new version.

## 6. Step 2: the local network

The crate `iroh-mdns-address-lookup` 0.6.1, from the authors of iroh, finds iroh
endpoints in the local network. It needs iroh 1.0 or later.

- The service name is `sameroot` **(call)**, so that only Sameroot nodes see each other.
  The record has the form `<endpoint id>._sameroot._udp.local`.
- For each endpoint that it finds, the node dials one time for each of its databases,
  with the blind opening. An endpoint that does not hold the database learns nothing and
  drops the stream. A holder accepts, and it goes into the known peers with the source
  `local`.
- The node tries each endpoint that mDNS sees again in each redial round (every 15 s),
  for each database that has no session with that endpoint.
- A refusal stops these dials for that endpoint and database for 10 minutes, or until
  mDNS reports the endpoint as expired. A refusal is a "not a holder" answer, a wrong
  reply, or no answer in time: a busy holder can look like a stranger.
- A known peer with the source `local` is redialled with the blind opening, not with
  the plain one.
- This step also works for a node that runs with no relay (`SAMEROOT_RELAY=none`).

**What the local network sees.** That the machine runs Sameroot, its endpoint id, and
its local addresses. The crate also publishes one relay URL by default; the node sets an
address filter that publishes only direct addresses **(call)**. The local network does not
see which databases the machine holds.

**A known limit.** Many container, virtual machine and office networks do not pass
multicast. The step then finds nothing, and the status must show that (§8).

## 7. Step 3: public discovery

Public discovery is off by default. A user turns it on for one database on one node.

### 7.1 Addresses

An item in §7.2 names endpoint ids. The node finds their addresses as it does today:
through the DNS address lookup of the `N0` preset, and from the `me` data of the
exchange.

The crate `iroh-mainline-address-lookup` 0.6.1 can publish and resolve addresses in the
Mainline DHT too. It is not in this design. It runs its own DHT node on the crate
`n0-mainline` 0.7, which it does not share. With §7.2 on the crate `mainline` 8, a node
would run two DHT nodes. It also publishes only relay URLs by default. It is a later
step, with one DHT node, when the owner wants addresses without the server of Number 0
(§10).

### 7.2 Holders

A node announces "this endpoint holds this database" as one item in the Mainline DHT
(BEP 44, a mutable item; crate `mainline` 8).

**Keys.** All keys come from the database id and a window of time, so only a party with
the id can find, read or write the item:

```
window = unix time / 600 s                                                    (call)
key    = Ed25519 key from BLAKE3-derive-key("sameroot 1 discovery key",  db ‖ window)
seal   = BLAKE3-derive-key("sameroot 1 discovery seal", db ‖ window)
value  = random 24-byte nonce ‖ XChaCha20-Poly1305(seal, nonce, CBOR {w, me, p})
```

**The item.** The sealed CBOR map has three keys:

- `w`: the endpoint id of the writer;
- `me`: the contact of the writer, in the form of `me` in `hello` (§5), with its relay
  and at most 4 direct addresses;
- `p`: endpoint ids of other holders: the writer and the peers of the item that the
  write replaces, and the peers of the writer whose `hello` had `pub`.

`me` is an addition of the builder (2026-12-02). Without it, a reader finds the address
of the writer only through the DNS server of Number 0 (§7.1), which a node without
relays, and the tests, do not have. The ids of `p` have no contact: the reader dials
them by id.

With the writer, the item names at most 28 ids. The DHT refuses a value above 1000
bytes, so the writer drops ids from the end of `p` until the value fits. A node with
public discovery off, and a node of version 0.1.1, is thus never named in the DHT. The
sequence number of the item is the time of the write in milliseconds, and always above
the sequence number of the item that it replaces. A write that another write came
before is tried once more, after a new read.

**The node, one time in each window, with a random delay:**

1. It reads the items of this window and of the window before.
2. It adds the ids that it does not know to the known peers, with the source `public`.
   It dials them with the blind opening. A known peer from `public` is always dialled
   with the blind opening. An item never replaces a known contact; it can only give a
   relay or addresses to a contact with the endpoint id only. A peer from `public`
   that gives no session within 3 windows **(call)** leaves the known peers, so that a
   false id is not dialled forever.
3. It writes its own item when no item of this window names it. Right before the
   write, it checks again that the node is online and that the setting is still on.
   After the write, it reads the item once more. Two first writes in one window can
   both seem to succeed, and the DHT keeps only the higher sequence number. When the
   item does not name the node, the node merges and writes once more.

The first round comes at once, when the setting goes on, a pending join starts, or the
node starts. The next round comes in the window after the window that the round read
and wrote, so a round that ended late does not skip a window. A round that fails comes
again after a quarter of a window. A round that stops because the node went offline
does not count. `sameroot offline on` stops the DHT client, and an offline node never
reads or writes the DHT.

One item for each window is sufficient: a new node needs only one holder that answers,
and the exchange (§5) gives it the others.

**A join with the database id only.** The invite gets a short form with no endpoint:
`sameroot:join?v=1&db=<hex>`. `sameroot join` with that form stores a pending join. The
node then reads the DHT for that database at once, and again after 15 s while it finds
no holder. Each further wait is twice as long, up to a quarter of a window (150 s). It
dials the holders that it finds with the blind opening. A holder whose dial fails waits
15 s, then twice as long after each further failure. The first session brings the
genesis, as a join brings it today (`needGenesis`). Rules **(call)**:

- A pending join reads the DHT. It writes nothing.
- A session that does not bring the genesis within 30 s after `hello` ends, so that a
  party with the database id cannot hold the session slots of a pending join.
- `sameroot join --cancel <id>` ends a pending join. A new join of the same database
  starts the waits again from 15 s.
- A node announces a database only when it holds the genesis and public discovery is on
  for that database on that node.
- After the first session, the pending join is an ordinary database. Public discovery
  stays off for it until the user turns it on.
- `sameroot status` shows a pending join and the time of the last read.

**What others see.**

- Nodes of the DHT see the IP address of the node that reads or writes, and the target
  of the item. The target does not give the database id, and the value is sealed.
- A party with the database id finds each holder that announces.

**Abuse.** A party with the id can write an item with wrong ids, or replace the item of
another node. The cost is dials that fail, or no discovery in that window. The sync
between nodes that know each other continues.

**Entry points.** The crate starts from four public nodes of the BitTorrent network:
`router.bittorrent.com`, `dht.transmissionbt.com`, `dht.libtorrent.org` and
`relay.pkarr.org`. A node can set its own list.

**A node with public discovery off for all its databases does not start the DHT.**

**A spike comes first.** These points are read from the source and the documents of the
crates, and they are not tested: a write and a read with a derived key from two nodes,
the replacement of an item, and the size limit. A throwaway test on the local test
network of the crate (`mainline::Testnet`) must confirm them. The result can change this
section.

## 8. What a user sees

- `sameroot status` shows, for each database, the sessions as today and the known peers
  by source, for example: `3 peer session(s) · known: invite 1, exchange 2, local 0,
  public off`.
- `sameroot peers` lists the known peers of a database: short endpoint id, source, time
  of the last session **(call)**.
- `SAMEROOT_DISCOVERY` is a list of `exchange` and `local`. The default is both; `none`
  turns both off.
- `sameroot discover public on|off` sets public discovery for one database. The node
  keeps the setting in its home directory.

## 9. Approaches

**For step 1**

| Approach | For | Against |
|---|---|---|
| A message in the session (**chosen**) | No new dependency. Nothing permanent. Old nodes continue to sync | The list lives only while sessions live; the file of known peers covers a restart |
| Records in the ledger under a reserved path | A signed list that each node holds | It stays in the ledger permanently. It shows endpoint ids to each party that replicates. A node that cannot write cannot announce itself |
| The `iroh-gossip` overlay | A ready membership protocol | A second overlay next to the sessions, only to learn peers |

**For step 3**

| Approach | For | Against |
|---|---|---|
| An own module on the crate `mainline` (**chosen**) | Small. Uses the hash contexts and the seal that Sameroot has. Tests on a local test network | Own code to keep. Needs the spike |
| `distributed-topic-tracker` 0.3.8 | Ready, with a written protocol that this design learned from. Gossip is an optional feature, and its base record has free content | A third-party crate of one author. A second set of keys and a rotation of secrets next to the hash contexts of Sameroot |
| BEP 5 `announce_peer` and `get_peers` | The standard way in BitTorrent | It returns an IPv4 address and a port. iroh cannot dial without an endpoint id, and a node behind NAT has no such address |
| A tracker server | Simple | A server that the project must run. The crate `iroh-content-discovery` 0.3.0 needs iroh 0.93 |

## 10. Decisions of the owner (2026-11-30)

1. **Defaults:** exchange on, local on, public off.
2. **Where the public setting is:** on each node for each database. No field in the
   genesis, so no format change.
3. **The blind opening** with its reply is part of this design.
4. **The DNS server of Number 0** stays as the source of addresses. Addresses in the DHT
   are a later step, on one DHT node (§7.1).
5. **The peer list is not in the ledger** (§9).

## 11. Order of work and tests

Each step is a separate piece of work with its own pull request.

1. **The exchange (§5).** Done. Tests:
   - `samerootd/tests/discovery.rs`, `three_nodes_form_a_mesh_and_survive_the_first`:
     B and C join through A and get a session with each other. A stops. B writes, and C
     receives the record. C restarts while A is down and finds B again. With
     `SAMEROOT_DISCOVERY=none` for all nodes, this test fails at the first step.
   - `a_node_with_the_exchange_off_is_not_named`.
   - `sameroot-sync/tests/exchange.rs`: a peer without `px` gets no `peers` message and
     keeps its session; the limits on lists and contacts.
2. **The blind opening (§4) and the local network (§6).** Done. Tests:
   - `samerootd/src/discovery.rs`, `a_blind_opening_is_bound_to_the_database_and_both_endpoints`.
   - `samerootd/tests/discovery.rs`,
     `holders_in_one_network_find_each_other_and_a_stranger_learns_nothing`: two nodes
     that hold one database, with no invite and no exchange, find each other through
     mDNS with relays off and sync; a third node with another database never sees the
     id. It runs on the CI runner; where a network does not pass multicast, this check is
     manual.
3. **Public discovery (§7).** Done. The spike on `mainline::Testnet` confirmed a write
   and a read with a derived key from two nodes, the replacement of an item by a higher
   sequence number, the refusal of a lower one, and the limit of 1000 bytes. Tests:
   - `samerootd/tests/public_discovery.rs`,
     `a_node_joins_with_the_database_id_only_and_receives_a_record`: A turns public
     discovery on; B joins with the database id only, finds A in the DHT, opens blind,
     gets the genesis and the records of A, and its pending join ends.
   - `a_node_with_public_discovery_off_or_offline_writes_nothing_to_the_dht`: no item
     in the windows around now while public discovery is off, and none while it is on
     and the node is offline; online again, an item that shows neither the database id
     nor the endpoint id.
   - `an_offline_node_stops_its_dht_client_and_its_waiting_join_reads_nothing` and
     `a_waiting_join_can_be_cancelled_and_started_again`.
   - `sameroot-sync/tests/genesis_deadline.rs`: a session that lacks the genesis ends
     when the genesis does not come in time.
   - `samerootd/src/public.rs`: the keys of a window, the seal (a party without the
     database id cannot open an item), the encoding and the trim to 1000 bytes, and a
     write, a replacement and a refusal on a local test network.
   - `sameroot-sync/tests/exchange.rs`,
     `only_a_peer_that_says_pub_counts_as_announcing_publicly`.

   The address of the writer comes from `me` in its item (§7.2), because the tests have
   no DNS server. The tests start their own `mainline::Testnet` on the loopback address
   and give it to the nodes with `SAMEROOT_DHT_BOOTSTRAP`; they never touch the public
   DHT.

## 12. Left to the builder

- the names of the CBOR keys and of the files in the home directory;
- how `sameroot-sync` passes `peers` lists between a session and the node;
- the numbers marked **(call)**, within the same order of magnitude;
- the layout of the modules and the wording of the status lines.

## 13. Documents to change with the code

- `README.md`: the quick start, where an invite is no longer the only way to find a peer.
- `docs/operations.md`: the settings and the new commands.
- `docs/threat-model.md`, "Ids and invites": what each kind of discovery shows, and to
  whom.
- Design 0003 §7.1: the two keys of `hello` and the message `peers`.
