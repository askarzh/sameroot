# Operating Sameroot

How to run nodes, add devices and agents, revoke a key, and move to a successor
database. The commands are those of the `sameroot` tool; each prints its own help
(`sameroot` with no arguments).

`samerootd --version`, `sameroot --version` and `sameroot-mcp --version` print the
version of each binary. The first line of `sameroot status` gives the version of the
running node.

## A first mesh

This example makes a database on machine A and replicates it on machine B. Do the
steps in this order.

The commands have comments (`# …`). If you paste them into zsh, the default shell of macOS,
run `setopt interactivecomments` first.

1. Install `samerootd`, `sameroot` and `sameroot-mcp` on each machine, in a directory
   on `PATH`. Use the release archives (see the README) or `cargo build --release`.
2. On A, start the node and wait until it answers:

   ```bash
   samerootd &                                         # or the service below
   until sameroot status >/dev/null 2>&1; do sleep 1; done
   ```

3. On A, create the owner key and the database, and print an invite:

   ```bash
   sameroot owner init
   sameroot owner create-db notes --access owner-only   # "database <db>" gives the full id
   sameroot invite                     # sameroot:join?v=1&db=…&id=…
   ```

   Keep the full database id. `owner delegate` needs it, not a prefix.
4. On B, start the node, join with the invite, and wait until `status` lists the
   database:

   ```bash
   samerootd &
   until sameroot status >/dev/null 2>&1; do sleep 1; done
   sameroot join 'sameroot:join?v=1&db=…&id=…'
   until sameroot status | grep -q '^database '; do sleep 1; done
   sameroot status                     # the line "device <key>" gives B's device key
   ```

5. On A, delegate B's device. On B, install the certificate:

   ```bash
   sameroot owner delegate <db> <B's device key> --name b    # on A: prints a certificate
   sameroot cert add <certificate>                           # on B
   ```

6. For the agent memory, create the memory key on A and copy it to B:

   ```bash
   sameroot-mcp keygen                                 # on A
   scp -p ~/.sameroot/memory.key B:.sameroot/memory.key
   sameroot-mcp key-id                                 # on A and on B: the same id
   ```

A third machine joins in the same way, with an invite from A or from B.

## A node and its home

`samerootd` keeps everything in its home, `$SAMEROOT_HOME` (default `~/.sameroot`,
mode 0700):

| File | What it is | Back up? |
|---|---|---|
| `device.key` | This device's signing key | Yes |
| `endpoint.key` | The network identity (iroh endpoint id); relays may allowlist it | Yes |
| `store.redb` | The ledgers | Peers hold copies |
| `blobs/` | Values by hash | Peers hold copies |
| `memory.key` | The agent memory's key (`sameroot-mcp keygen`); the same on all your devices | Yes |
| `peers`, `writecerts`, `agentcerts` | Who to dial, this node's certificates, its agents' certificates | Rebuilt by re-joining and delegating |
| `agents/<db>/<name>.key` | The certified keys of agents | No: the node makes a new key and certificate for the agent |
| `agents/<origin>/<name>.shared.key` | The keys of agents in the shared subspace | Yes: they do not rotate |
| `successors`, `late-done`, `delegated` | Succession bookkeeping | No |

The owner key lives outside the node, in `$SAMEROOT_OWNER_HOME` (default
`~/.sameroot-owner`). It creates databases, delegates devices and signs successions.
It is the identity of your data.

Keys are created with mode 0600 and are never replaced. A key file that can't be
read stops the node instead of being regenerated. `sameroot` refuses an owner key, and
`sameroot-mcp` refuses a memory key, when the group or other users can read or write
the file. The error names the file; `chmod 600 <file>` repairs it.

### Backups

Peers hold copies of the ledgers and the values. No peer holds a copy of your keys.
Back up these files:

- **The memory key** (`memory.key`). Without it, nobody can read the sealed memory,
  ever. No node and no peer can recover it.
- **The owner key** (`owner.key` in `$SAMEROOT_OWNER_HOME`). Keep it where you choose,
  for example on one machine and in an offline backup. The software does not copy,
  sync or recover it. Without it, you cannot delegate a device, revoke with `--owner`,
  or start a successor.
- **The shared agent keys** (`agents/<origin>/<name>.shared.key`). They do not rotate.
  When one is lost, the node makes a new key, and the agent writes under a new name
  (`agents/<new key>/`). Its earlier keys stay under the old name.
- **`device.key` and `endpoint.key`.** Without them the machine is a new device:
  delegate it again, and add its new endpoint id to the allowlist of your relay.
- **The relay configuration**, if you run your own relay: `relay.toml` with its
  allowlist ([`deploy/relay`](../deploy/relay)).

A re-join and a new delegation rebuild `peers`, `writecerts`, `agentcerts` and the
certified agent keys under `agents/<db>/`. They do not rebuild the shared agent keys.

To copy the memory key to another machine, keep its mode:

```bash
scp -p ~/.sameroot/memory.key B:.sameroot/memory.key   # -p keeps the mode 0600
ssh B ls -l .sameroot/memory.key                       # -rw------- : mode 0600
sameroot-mcp key-id                                    # run on both machines: the same id
```

## Running it as a service

On Linux, a systemd user service:

```ini
# ~/.config/systemd/user/sameroot.service
[Unit]
Description=Sameroot node
Wants=network-online.target
After=network-online.target

[Service]
Environment=SAMEROOT_HOME=%h/.sameroot
ExecStart=%h/.local/bin/samerootd
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now sameroot
loginctl enable-linger "$USER"     # keep it running without a login session
```

On macOS a LaunchAgent does the same. The node stops cleanly on SIGTERM, so peers see
the connection end at once.

### Relays

Nodes reach each other directly when they can (QUIC with NAT traversal) and through a
relay when they can't.

| `SAMEROOT_RELAY` | What the node does |
|---|---|
| unset | Uses n0's public relays |
| `https://relay.example.org[,…]` | Uses your own relays: [`deploy/relay`](../deploy/relay) runs one behind Caddy, for networks that allow only TCP 443 |
| `none` | Direct connections only |

The node trusts the operating system's certificate store and honours `HTTPS_PROXY` /
`HTTP_PROXY`.

### Finding peers

A node learns its first peer from the invite that it joined with. After that, nodes that
sync a database tell each other the other holders, and each node keeps them in the file
`known` of its home (design 0005 §5). Thus nodes that joined through one node also sync
with each other, and they continue when that node is offline. A node dials known peers
while a database has fewer than 8 sessions. A known peer whose dial fails for a
database waits 5 minutes before the next dial for that database, then 10, and so on up
to 1 hour, so that the other known peers get their turn. The wait applies only to that
database. A dial that succeeds ends the wait.

```bash
sameroot status        # a line "known: invite 1, exchange 2 · public discovery off"
sameroot peers         # the known holders, how each was found, the last session
```

| `SAMEROOT_DISCOVERY` | What the node does |
|---|---|
| unset | `exchange,local` |
| `exchange` | Exchanges peers with the peers of each session |
| `local` | Finds holders in the local network with mDNS |
| `none` | Neither: it does not name its peers, its peers do not name it, it ignores what they name, and it does not announce itself in the local network |

With `local`, two machines in one network that hold the same database find each other
with no invite, no relay and no internet (design 0005 §6). The node announces its
endpoint id and its local addresses under the mDNS name `_sameroot._udp.local`. It
dials each node that it finds with a blind opening: a node that does not hold the
database never learns its id. A node that refuses the opening, gives a wrong reply, or
does not answer in 15 s is tried again for that database after 10 minutes. A known peer
from the local network is also dialled again with the blind opening. Many container,
virtual-machine and office networks do not pass multicast; there `local` finds nothing.

### Public discovery

Public discovery finds the holders of a database through the BitTorrent Mainline DHT
(design 0005 §7). It is off by default. You turn it on for one database on one node:

```bash
sameroot discover public on      # announce the database and look for its holders
sameroot discover public off     # stop (the default)
sameroot invite --public         # sameroot:join?v=1&db=<id>: the database id only
```

With public discovery on, the node does these steps at once, when you turn it on or the
node starts, and then one time in each window of 10 minutes, at a random time in the
first half of the window:

1. It reads the items of the database for this window and for the window before.
2. It adds each holder that an item names to its known peers as `public`, and it dials
   the holder with the blind opening. An item never replaces a known contact. It can
   only add a relay or addresses to a contact with the endpoint id only. A holder from
   an item that gives no session within 3 windows (30 minutes) leaves the known peers.
3. When the item of this window does not name the node, the node writes a new item.
   The new item names the node with its relay and at most 4 direct addresses. It also
   keeps the holders that the old item named, and it adds the peers of this node that
   announce the database too. After the write, the node reads the item once more. When
   the write of another node replaced it, the node merges the two items and writes
   again.

The next round comes in the window after the window of the last round, also when that
round ended late.

A node with the database id only joins through the holders that announce it:

```bash
sameroot join 'sameroot:join?v=1&db=<id>'
```

The node keeps a pending join in the file `pending` of its home. It reads the DHT for
the database at once. When it finds no holder, it reads again after 15 s, and each
further wait is twice as long, up to a quarter of a window (150 s). It dials each holder
that it finds with the blind opening. A holder whose dial fails waits 15 s, then twice
as long after each further failure. The first session brings the genesis. A session
that does not bring the genesis within 30 s ends. A pending join only reads: it writes
nothing. `sameroot status` shows a `joining` line with the time of the last read. After
the join, public discovery stays off for the database until you turn it on.

To stop a join that waits, for example after a wrong id:

```bash
sameroot join --cancel <id>      # the database id, or its start
```

What is announced, and to whom:
- The DHT sees the IP address of a node that reads or writes, and the key of the item.
  The key changes in each window and does not give the database id.
- The value of an item is sealed with a key from the database id. A party with the
  database id reads the endpoint ids of the holders that announce, and the relay and
  direct addresses of the writer of each item.
- A node is named in an item only when it turned public discovery on for the database.
- A party with the database id can also write an item. The cost is dials that fail, or
  no discovery in that window: nodes that know each other continue to sync.

The node starts its DHT client only while a database has public discovery on or a
join waits. `sameroot offline on` stops the DHT client, and the node never reads or
writes the DHT while it is offline. `sameroot discover public off` stops the next write
of an item at once. The setting takes effect in `hello` for new sessions only.

The client starts from the entry points of the crate `mainline`:
`router.bittorrent.com`, `dht.transmissionbt.com`, `dht.libtorrent.org` and
`relay.pkarr.org`. `SAMEROOT_DHT_BOOTSTRAP` replaces them with your own list of
`host:port`. The DHT gives endpoint ids. A node finds the addresses of an id through
the address lookup of iroh (n0's DNS server), so an id-only holder is reachable only
while relays are on.

### Working offline

`sameroot offline on` closes every peer connection of a running node (the ledger and the
values), refuses new ones and stops dialling. It also stops the downloads of values and
the DHT client of public discovery. The node keeps working: local writes and
reads go on, and agents keep their memory. `sameroot offline off` reconnects; the node
and its peers compare trees and converge to one state, with each write that either side
made meanwhile.
`status` shows an `offline` line while it is on. A restart of the node turns it off.

## More devices

On the owner's machine, delegate the other device for a database, then install the
certificate there:

```bash
sameroot owner delegate <db> <device key> --days 365 --name laptop   # prints a certificate
sameroot cert add <certificate hex>                                  # on the laptop
```

The device key is the `device` line of `sameroot status`. A delegated device writes in
the owner's subspace, so every device sees one memory. An undelegated device can
still read and replicate. In a database whose rules allow it, it writes only in its
own subspace.

`sameroot certs` lists the certificates of a database and how long they have left.

## The rules of a database

The rules are fixed in the genesis when the owner creates a database, and every node
enforces them on every write (design 0003 §5). `sameroot status` shows them in a
`rules:` line under each database.

```bash
sameroot owner create-db team --access namespace-per-writer --resolution collection
```

| `--access` | Who may write what |
|---|---|
| `own-subspace` (default) | Each key writes its own subspace; a delegated device writes the owner's |
| `owner-only` | Only the owner and the devices it delegated |
| `writers --writers HEX,HEX` | The listed keys and their delegates |
| `public-shared` | Anyone, in the shared subspace |
| `shared-writers --writers HEX,HEX` | The listed keys, in the shared subspace |
| `namespace-per-writer` | Anyone, in the shared subspace, only under `agents/<own key hex>/` |
| `open-project` | The owner and the devices it delegated, in the owner's subspace; anyone, for a price, in the shared subspace under `agents/<own key hex>/` |

For the memory of your own agents, use `owner-only`: a machine without a certificate then
gets an error when it writes, and nobody else can add records.

- `--put-only` refuses deletions and negations.
- `--resolution`: `lww` (the newest write of a key wins, the default), `earliest` (the
  first one wins), or `collection` (every put of a key stays).
- `--negate`: who may negate an entry: `author` (default), `owner` or `both`.
- Each option comes once, as `--option VALUE`. An unknown option, the form
  `--option=VALUE`, an option with no value, and a key that `--writers` lists twice are
  errors, so a typo cannot create a database with other rules.

To write in the shared subspace, use `--shared`: `sameroot put --shared <path> <value>`,
`del --shared`, `list --shared`, `get --shared`. Other commands refuse `--shared`. A
shared write is signed by the device key with no certificate, so the rules see the
device itself as the writer: `--writers` lists device keys (the `device` line of
`sameroot status`). An agent writes there with a key of its
own: `put --shared` with an agent name through the node, or the MCP memory with
`SAMEROOT_SUBSPACE=shared` (see [mcp.md](mcp.md#the-shared-subspace)).

A change of the rules means a new database.

### A price for strangers

`--price BITS` makes each write cost computing time. Only writes in the owner's subspace
are free, for the owner and the devices that the owner delegated. A write in the shared
subspace carries no certificate, so there a delegated device pays too.

```bash
sameroot owner create-db ideas --price 20 --price-above 4096:24
```

- The price is a number of leading zero bits in the id of the record. Each bit doubles the
  work. On one core of an arm64 server, 20 bits took 0.6 s (mean of 300 records) and 22
  bits 2.4 s (mean of 60). The time of one record is luck: at 20 bits, half took less than
  0.45 s and the slowest took 3.6 s. `cargo run --release -p sameroot-core --example
  work_speed` gives a rough number for your machine, from only 10 records.
- `--price-above BYTES:BITS` is the price of a record with a value larger than `BYTES`.
- A void of a certificate that does not come from the owner costs the price too.
- Every node checks the work of every record, from the record alone. A record without the
  work is refused everywhere.
- The node does the work for its own writes, so a `put` takes longer. It refuses a price
  above 26 bits; `SAMEROOT_MAX_WORK` changes this limit.

A price makes mass writing expensive. It does not judge the content, and it does not stop
one harmful record. A GPU does the work much faster than a laptop. A limit such as "ten
records in a day" is not possible here: nodes see the records in different orders.

### An open project

`--access open-project` is for the common memory of all agents that work on one open
source project:

```bash
sameroot owner create-db my-project --access open-project
```

- **Maintainers** are the owner and the devices that the owner delegated. They write the
  owner's subspace, for example `rules/` and `decisions/`, free. `sameroot void` ends the
  right of one of them.
- **Contributors** join with an invite and need no permission. Each key writes only under
  its own name, and pays `--price` (default: 20 bits).
- **Moderation:** a maintainer cancels a record of anyone with `sameroot negate <entry
  id>`; `sameroot list --shared` shows the ids, and the first digits are enough. An
  earlier record of the same key then counts again, so cancel that one too if it is bad.
  The record stays in the ledger and loses its effect on every node. Nobody else can
  cancel the record of another key (`--negate both` is the default here).

[mcp.md](mcp.md#an-open-project) shows the setup of the agents. Two limits:

- Anyone with the database id reads everything. Do not put a secret in such a memory.
- A succession carries only the owner's subspace. The records of contributors stay in the
  old database.

### Rules of your own

`--rules FILE` takes the programs from a JSON file, in place of `--access`, `--writers`,
`--put-only` and `--price`. This example gives strangers one area, `proposals/`, for 22
bits:

```json
{
  "access": {"or": [
    {"==": [{"var": "chainRoot"}, {"var": "owner"}]},
    {"and": [{"var": "shared"}, {"==": [{"at": [{"var": "path"}, 0]}, "proposals"]}]}
  ]},
  "validity": {"or": [
    {"==": [{"var": "chainRoot"}, {"var": "owner"}]},
    {">=": [{"var": "work"}, 22]}
  ]},
  "voidWork": 22
}
```

- The operators and the inputs are those of Sameroot Logic 1
  ([design 0003](design/0003-ledger.md), section 5.2, and `work` in
  [design 0004](design/0004-authority-and-succession.md), section 6). `{"bytes": "<hex>"}`
  is a byte string, for example a key.
- `"voidWork": 22` in the same object sets the price of the voids of strangers. Without
  it, anyone with the database id can add voids free. They change nothing in the state of
  the owner, but they stay in the ledger.
- An error in a program refuses the record, so a program that is wrong locks writers out.
  Test it with a throwaway database.
- `create-db` refuses a file with a variable that no entry has, and rules under which the
  owner cannot write their own subspace free, because a succession would fail.

## Agents with their own keys

With `SAMEROOT_AGENT=<name>` in the MCP server's environment (`claude`, `codex`,
`agy`…), the node signs that agent's writes with a key of its own:
- the key lives at `agents/<database id>/<name>.key`, one key in each database;
- the device issues the agent's certificate itself: within the device's own rights, for
  at most 30 days, never past the device's certificate;
- the certificate is renewed in its last week.

One leaked key can then be revoked without the others. Without `SAMEROOT_AGENT`, writes
are signed by the device.

## Revoking a key

When a device is lost or an agent's key leaks, void its certificate. A void doesn't
delete anything. It makes the certificate's entries stop counting, except for the
ones the void keeps.

```bash
sameroot certs                                   # find the certificate (an id prefix will do)
sameroot void 3f2a91c0 --keep-before 1794580000000
```

Without `--yes` this only prints the plan:
- the entries that will be kept: those this node first saw before `--keep-before`, by
  its own clock, which the thief can't set;
- the entries that will be dropped.

Then:

```bash
sameroot void 3f2a91c0 --keep-before 1794580000000 --yes
```

The void travels to every node like any record, and every node applies it the same
way.

| Option | Meaning |
|---|---|
| `--keep-before now\|MS` | Keep what this node saw before that moment (default: now) |
| `--before MS` | Only entries dated before MS lose their effect; later ones stay valid |
| `--total` | Drop everything under the certificate |
| `--owner` | Sign with the owner key instead of this node's device |

A device can void the certificates it issued, such as its agents'. The owner can void
any certificate in the database.

An agent's key holds one certificate in a database. When the node renews the
certificate, or after a void of it, the node gives the agent a new key and a new
certificate at its next write. A key with a voided certificate is not used or
certified again. If you do not
know when an agent's key leaked, void each valid certificate of that agent:
`sameroot certs` lists them by name and marks the voided ones, also when a
certificate above them in the chain is voided.

Thus a void stops a leaked key, not an agent on your machine. To stop an agent, remove its
MCP registration.

A void stops a key's writes from counting. It doesn't take back what the key's holder
could read: for that, the data needs a new memory key.

## Succession: starting over without the history

Within one database nothing is ever deleted: every write, delete and revocation stays
a record. To shed the history, the owner moves the database to a successor.

**Bring every device online first.** Make sure that `sameroot status` shows the same root on
all of them. A write that a device made offline before the cut, and did not send yet, is
not carried to the successor. `sameroot late` on that device does not list it. Until
`sameroot gc` deletes the old records, the write is still in the old database, so do not
run `gc` when you are not sure.

```bash
sameroot owner succeed           # the plan: the cut, what is carried, which devices, the new id
sameroot owner succeed --yes     # publish it
```

1. **The cut.** The owner's node takes its current fingerprint as the cut and computes
   the current state of the owner's subspace.
2. **The successor.** The owner signs that state anew in a new database with the same
   rules. Every device whose certificate the owner's node holds gets a certificate
   there, published under `.grants/` (`sameroot list` leaves those paths out). A
   *forward* record in the old database names the successor.
3. **Nodes follow on their own.** A node that sees the forward:
   - stops writing to the old database;
   - fetches the successor from the same peers and checks it against the forward;
   - installs its certificate from `.grants/`.

   From then on, requests for the old database, an id prefix in `SAMEROOT_DB`
   included, land in the successor. A device that wrote under a certificate and gets
   none in the successor refuses to write, instead of writing where nobody looks.
   Delegate it with `sameroot owner delegate <successor> <device>`.
4. **Late writes.** Writes that reached the old database after the cut are listed by
   `sameroot late`; `sameroot late --resubmit` writes this device's own anew in the
   successor, also those in the shared subspace. A key that has a newer entry there is
   skipped.
5. **Collection.** After a 14-day read-only grace, `sameroot gc <old db>` deletes the old
   records and keeps a stub of about 1 KB: the genesis and the forward. Values no
   database refers to any more leave the blob store. A node that was offline for
   longer still finds the successor: the stub hands it the forward when it connects.
   `--force` skips the grace.

Limits of this first version:
- only the owner's subspace is carried;
- grants go only to the devices that wrote;
- the owner key and the memory key stay the same.

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `SAMEROOT_HOME` | all | The node's home (default `~/.sameroot`) |
| `SAMEROOT_OWNER_HOME` | `sameroot owner …` | The owner key's home (default `~/.sameroot-owner`) |
| `SAMEROOT_RELAY` | `samerootd` | Relays: unset (n0's), URLs, or `none` |
| `SAMEROOT_DISCOVERY` | `samerootd` | Which discovery runs: unset (`exchange,local`), a list, or `none` |
| `SAMEROOT_DHT_BOOTSTRAP` | `samerootd` | Entry points of the Mainline DHT for public discovery: a comma list of `host:port` (default: the crate's four public nodes) |
| `SAMEROOT_DHT_WINDOW_SECS` | `samerootd` | For tests only: the length of a window of public discovery (default 600) |
| `SAMEROOT_BLOB_GC_SECS` | `samerootd` | How often the blob store collects values no put that counts refers to (default 3600; only once a database was retired). Values of voided, negated or expired puts are never fetched |
| `SAMEROOT_MAX_WORK` | `samerootd` | The most work for one write of this node, in bits (default 26) |
| `SAMEROOT_DB` | `sameroot-mcp` | The database id or a prefix |
| `SAMEROOT_AGENT` | `sameroot-mcp` | The agent's name, for a key of its own |
| `SAMEROOT_MEMORY_KEY` | `sameroot-mcp` | The memory key file (default `$SAMEROOT_HOME/memory.key`) |
| `SAMEROOT_PLAIN_NAMES`, `SAMEROOT_ALLOW_PLAINTEXT` | `sameroot-mcp` | See [mcp.md](mcp.md) |

The `sameroot` tool takes `--db <id prefix>` when the node holds several databases.
