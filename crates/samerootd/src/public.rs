//! Public discovery through the BitTorrent Mainline DHT (design 0005 §7.2): the keys
//! of each window, the sealed item that names the holders of a database, the files
//! of the setting and of the pending joins, and the DHT client.
//!
//! The node keeps two files in its home directory, one database id in hex per line:
//! `public` (public discovery is on for the database on this node) and `pending` (a
//! join with the database id only waits for its first session).
//!
//! Only a party with the database id can compute the keys of an item. The value of
//! an item is a random 24-byte nonce and the XChaCha20-Poly1305 ciphertext of a CBOR
//! map: `w` (the endpoint id of the writer), `me` (the contact of the writer, as in
//! `hello`) and `p` (endpoint ids of other holders that announce the database).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use mainline::async_dht::AsyncDht;
use mainline::errors::{ConcurrencyError, PutMutableError};
use mainline::{Dht, MutableItem, SigningKey};
use sameroot_core::Digest;
use sameroot_core::cbor::{self, Map, Value};

use crate::discovery::{contact_of, invite_from_offer};
use iroh::EndpointId;
use sameroot_rpc::Invite;
use sameroot_sync::OfferedPeer;

/// The length of a window of time in seconds: each window has other keys.
pub const DEFAULT_WINDOW_SECS: u64 = 600;
/// The first wait before a join with the id only reads the DHT again, when its read
/// found no holder. Each further wait is twice as long, at most a quarter of a window.
pub const WAITING_JOIN_FIRST_RETRY: Duration = Duration::from_secs(15);
/// The largest value that the DHT accepts in a mutable item (BEP 44).
pub const MAX_ITEM_BYTES: usize = 1000;
/// The length of the random nonce in front of the ciphertext.
pub const NONCE_BYTES: usize = 24;
/// The length of the authentication tag at the end of the ciphertext.
pub const TAG_BYTES: usize = 16;
/// Most direct addresses in the contact of the writer.
pub const MAX_ANNOUNCED_ADDRESSES: usize = 4;
/// Most endpoint ids in `p`: with the writer, 28 ids in total (design 0005 §7.2).
pub const MAX_NAMED_PEERS: usize = 27;
/// Most endpoint ids of `p` that a reader takes from one item.
pub const MAX_READ_PEERS: usize = 64;
/// How long the start of the DHT client may take, its bootstrap included.
pub const CLIENT_START_TIMEOUT: Duration = Duration::from_secs(30);

const KEY_CONTEXT: &str = "sameroot 1 discovery key";
const SEAL_CONTEXT: &str = "sameroot 1 discovery seal";

/// The window of time that `unix_secs` falls in.
pub fn window_of(unix_secs: u64, window_secs: u64) -> u64 {
    unix_secs / window_secs.max(1)
}

/// The keys of the item of one database in one window.
pub struct WindowKeys {
    /// Signs the item; its public key gives the target of the item in the DHT.
    pub signing: SigningKey,
    /// Seals the value of the item.
    pub seal: [u8; 32],
}

impl WindowKeys {
    /// The keys of `db` in `window`.
    pub fn of(db: &Digest, window: u64) -> WindowKeys {
        let mut input = Vec::with_capacity(40);
        input.extend_from_slice(&db.0);
        input.extend_from_slice(&window.to_be_bytes());
        WindowKeys {
            signing: SigningKey::from_bytes(&Digest::derive(KEY_CONTEXT, &input).0),
            seal: Digest::derive(SEAL_CONTEXT, &input).0,
        }
    }

    /// The public key under which the DHT keeps the item.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }
}

/// What one item says: who wrote it, how to reach the writer, and other holders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicItem {
    /// The endpoint id of the writer.
    pub writer: [u8; 32],
    /// The contact of the writer, in the normal form of [`contact_of`].
    pub writer_contact: Option<Value>,
    /// Endpoint ids of other holders that announce the database.
    pub peers: Vec<[u8; 32]>,
}

impl PublicItem {
    /// True when the item names `endpoint` as its writer or as a peer.
    pub fn names(&self, endpoint: &[u8; 32]) -> bool {
        self.writer == *endpoint || self.peers.contains(endpoint)
    }

    fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert("w", Value::Bytes(self.writer.to_vec()))
            .insert_opt("me", self.writer_contact.clone())
            .insert(
                "p",
                Value::Array(
                    self.peers
                        .iter()
                        .map(|peer| Value::Bytes(peer.to_vec()))
                        .collect(),
                ),
            );
        cbor::encode(&Value::Map(map))
    }

    fn decode(bytes: &[u8]) -> Option<PublicItem> {
        let Ok(Value::Map(map)) = cbor::decode(bytes) else {
            return None;
        };
        let writer = match map.get("w") {
            Some(Value::Bytes(id)) => <[u8; 32]>::try_from(id.as_slice()).ok()?,
            _ => return None,
        };
        let peers = match map.get("p") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| match item {
                    Value::Bytes(id) => <[u8; 32]>::try_from(id.as_slice()).ok(),
                    _ => None,
                })
                .take(MAX_READ_PEERS)
                .collect(),
            _ => Vec::new(),
        };
        Some(PublicItem {
            writer,
            writer_contact: map.get("me").cloned(),
            peers,
        })
    }

    /// The sealed value of the item, with as many peers dropped from the end as
    /// necessary to fit [`MAX_ITEM_BYTES`]. Returns the item as it was sealed, or
    /// `None` when even the item without peers does not fit.
    pub fn seal_to_fit(&self, seal: &[u8; 32]) -> Option<(Vec<u8>, PublicItem)> {
        let mut fitted = self.clone();
        fitted.peers.truncate(MAX_NAMED_PEERS);
        loop {
            let plaintext = fitted.encode();
            if NONCE_BYTES + plaintext.len() + TAG_BYTES <= MAX_ITEM_BYTES {
                return Some((seal_bytes(seal, &plaintext), fitted));
            }
            fitted.peers.pop()?;
        }
    }

    /// The item in a sealed value; `None` for a value that this seal key cannot
    /// open, or that is not an item.
    pub fn open(seal: &[u8; 32], sealed: &[u8]) -> Option<PublicItem> {
        if sealed.len() < NONCE_BYTES + TAG_BYTES {
            return None;
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_BYTES);
        let nonce = XNonce::try_from(nonce).ok()?;
        let plaintext = XChaCha20Poly1305::new(seal.into())
            .decrypt(&nonce, ciphertext)
            .ok()?;
        PublicItem::decode(&plaintext)
    }
}

fn seal_bytes(seal: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).expect("operating system random source");
    let ciphertext = XChaCha20Poly1305::new(seal.into())
        .encrypt(&XNonce::try_from(&nonce[..]).expect("24 bytes"), plaintext)
        .expect("encryption of an in-memory buffer");
    let mut sealed = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    sealed
}

/// The contact that a writer puts in its item: the relay and at most
/// [`MAX_ANNOUNCED_ADDRESSES`] direct addresses, loopback and link-local ones last.
pub fn announced_contact(relay: Option<&str>, addrs: &[String]) -> Value {
    let mut ranked: Vec<&String> = addrs.iter().collect();
    ranked.sort_by_key(|addr| match addr.parse::<SocketAddr>() {
        Ok(socket) if socket.ip().is_loopback() => 2,
        Ok(SocketAddr::V6(socket)) if socket.ip().is_unicast_link_local() => 1,
        Ok(SocketAddr::V4(socket)) if socket.ip().is_link_local() => 1,
        _ => 0,
    });
    let chosen: Vec<String> = ranked
        .into_iter()
        .take(MAX_ANNOUNCED_ADDRESSES)
        .cloned()
        .collect();
    contact_of(relay, &chosen)
}

/// The peers of a new item: the writer and the peers of the item it replaces, and
/// the peers of this node that said `pub`, each once and never `own`. The writer of
/// the old item comes first, then the own peers, then the old peers.
pub fn merged_peers(
    replaced: Option<&PublicItem>,
    own_public_peers: &[[u8; 32]],
    own: &[u8; 32],
) -> Vec<[u8; 32]> {
    let mut seen = HashSet::new();
    replaced
        .map(|item| item.writer)
        .into_iter()
        .chain(own_public_peers.iter().copied())
        .chain(replaced.into_iter().flat_map(|item| item.peers.clone()))
        .filter(|peer| peer != own && seen.insert(*peer))
        .collect()
}

/// The holders of `db` that an item names, as invites: the writer with its contact
/// (or its id only, when the contact is missing or not valid), and the peers by id.
/// Ids that are not valid endpoint ids are left out.
pub fn holders_named_in(db: &Digest, item: &PublicItem) -> Vec<Invite> {
    let by_id_only = |endpoint: &[u8; 32]| {
        EndpointId::from_bytes(endpoint).ok().map(|id| Invite {
            db: db.to_hex(),
            endpoint: id.to_string(),
            relay: None,
            addrs: Vec::new(),
        })
    };
    let writer = item
        .writer_contact
        .as_ref()
        .and_then(|contact| {
            invite_from_offer(
                db,
                &OfferedPeer {
                    endpoint: item.writer,
                    contact: contact.clone(),
                },
            )
        })
        .or_else(|| by_id_only(&item.writer));
    writer
        .into_iter()
        .chain(item.peers.iter().filter_map(by_id_only))
        .collect()
}

/// A set of database ids kept in a file, one id in hex per line.
pub struct DatabaseSet {
    path: PathBuf,
    ids: BTreeSet<Digest>,
}

impl DatabaseSet {
    /// Reads the set; a missing file is an empty set, and bad lines are skipped. Any
    /// other read error is an error, so that a later save cannot drop the ids of a
    /// file that this node could not read.
    pub fn load(path: PathBuf) -> std::io::Result<DatabaseSet> {
        let body = match std::fs::read_to_string(&path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{}: {e}", path.display()),
                ));
            }
        };
        let ids = body
            .lines()
            .filter_map(|line| Digest::from_hex(line.trim()))
            .collect();
        Ok(DatabaseSet { path, ids })
    }

    /// True when `db` is in the set.
    pub fn contains(&self, db: &Digest) -> bool {
        self.ids.contains(db)
    }

    /// The ids in the set.
    pub fn ids(&self) -> Vec<Digest> {
        self.ids.iter().copied().collect()
    }

    /// Puts `db` in the set (`member`) or takes it out. When the set changes, it
    /// writes the file first and changes the set in memory only after the write
    /// succeeded. Returns true when the set changed.
    pub fn set(&mut self, db: Digest, member: bool) -> std::io::Result<bool> {
        let mut changed_ids = self.ids.clone();
        let changed = if member {
            changed_ids.insert(db)
        } else {
            changed_ids.remove(&db)
        };
        if changed {
            self.save(&changed_ids)?;
            self.ids = changed_ids;
        }
        Ok(changed)
    }

    fn save(&self, ids: &BTreeSet<Digest>) -> std::io::Result<()> {
        let body: String = ids.iter().map(|id| format!("{}\n", id.to_hex())).collect();
        let aside = self.path.with_extension("tmp");
        {
            let mut file = std::fs::File::create(&aside)?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&aside, &self.path)
    }
}

/// What a read of one window found.
#[derive(Default)]
pub struct WindowRead {
    /// The item, when the seal key of the window opens it.
    pub item: Option<PublicItem>,
    /// The sequence number of the most recent item at the key, opened or not: a new
    /// write must go above it.
    pub seq: Option<i64>,
}

/// Why a write of an item failed.
#[derive(Debug)]
pub enum WriteFailure {
    /// Another write came first: read again before the next try.
    Conflict,
    /// Any other failure.
    Other(String),
}

impl std::fmt::Display for WriteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteFailure::Conflict => f.write_str("another write came first"),
            WriteFailure::Other(reason) => f.write_str(reason),
        }
    }
}

/// The state of public discovery on a node: the setting, the pending joins, the
/// schedule of the rounds, and the DHT client, which starts only when a round needs
/// it.
pub struct PublicDiscovery {
    announced: Mutex<DatabaseSet>,
    pending_joins: Mutex<DatabaseSet>,
    last_read_ms: Mutex<HashMap<Digest, u64>>,
    next_round_at: Mutex<HashMap<Digest, Instant>>,
    rounds_running: Mutex<HashSet<Digest>>,
    waiting_join_reads: Mutex<HashMap<Digest, u32>>,
    client: tokio::sync::Mutex<Option<AsyncDht>>,
    /// Wakes the loop of the rounds when a database needs a round now.
    pub wake: tokio::sync::Notify,
    window_secs: u64,
    bootstrap: Option<Vec<String>>,
}

impl PublicDiscovery {
    /// Loads the files from `home`. `window_secs` is the length of a window;
    /// `bootstrap` replaces the entry points of the crate when it is set. A file that
    /// exists but cannot be read is an error.
    pub fn load(
        home: &std::path::Path,
        window_secs: u64,
        bootstrap: Option<Vec<String>>,
    ) -> std::io::Result<Self> {
        Ok(PublicDiscovery {
            announced: Mutex::new(DatabaseSet::load(home.join("public"))?),
            pending_joins: Mutex::new(DatabaseSet::load(home.join("pending"))?),
            last_read_ms: Mutex::new(HashMap::new()),
            next_round_at: Mutex::new(HashMap::new()),
            rounds_running: Mutex::new(HashSet::new()),
            waiting_join_reads: Mutex::new(HashMap::new()),
            client: tokio::sync::Mutex::new(None),
            wake: tokio::sync::Notify::new(),
            window_secs: window_secs.max(1),
            bootstrap,
        })
    }

    /// The length of a window.
    pub fn window(&self) -> Duration {
        Duration::from_secs(self.window_secs)
    }

    /// True when public discovery is on for `db` on this node.
    pub fn is_announced(&self, db: &Digest) -> bool {
        self.announced.lock().expect("announced").contains(db)
    }

    /// The databases with public discovery on.
    pub fn announced(&self) -> Vec<Digest> {
        self.announced.lock().expect("announced").ids()
    }

    /// Turns public discovery on or off for `db`. Turning it on asks for a round now.
    pub fn set_announced(&self, db: Digest, on: bool) -> std::io::Result<()> {
        let changed = self.announced.lock().expect("announced").set(db, on)?;
        if changed && on {
            self.round_now(db);
        }
        Ok(())
    }

    /// The pending joins with the database id only.
    pub fn pending_joins(&self) -> Vec<Digest> {
        self.pending_joins.lock().expect("pending joins").ids()
    }

    /// Stores a pending join of `db` and asks for a round now. The waits between the
    /// reads of the join start again from [`WAITING_JOIN_FIRST_RETRY`].
    pub fn add_pending_join(&self, db: Digest) -> std::io::Result<()> {
        self.pending_joins
            .lock()
            .expect("pending joins")
            .set(db, true)?;
        self.waiting_join_reads
            .lock()
            .expect("waiting join reads")
            .remove(&db);
        self.round_now(db);
        Ok(())
    }

    /// True when a join of `db` with the database id only waits.
    pub fn is_pending_join(&self, db: &Digest) -> bool {
        self.pending_joins
            .lock()
            .expect("pending joins")
            .contains(db)
    }

    /// Ends the pending join of `db`, if there is one. Returns true when it ended.
    pub fn end_pending_join(&self, db: &Digest) -> std::io::Result<bool> {
        let ended = self
            .pending_joins
            .lock()
            .expect("pending joins")
            .set(*db, false)?;
        if ended {
            self.last_read_ms.lock().expect("last read").remove(db);
            self.waiting_join_reads
                .lock()
                .expect("waiting join reads")
                .remove(db);
        }
        Ok(ended)
    }

    /// When the DHT was last read for `db` (unix ms), if it was.
    pub fn last_read_ms(&self, db: &Digest) -> Option<u64> {
        self.last_read_ms
            .lock()
            .expect("last read")
            .get(db)
            .copied()
    }

    /// Notes a read of the DHT for `db` at `now_ms`.
    pub fn note_read(&self, db: Digest, now_ms: u64) {
        self.last_read_ms
            .lock()
            .expect("last read")
            .insert(db, now_ms);
    }

    fn round_now(&self, db: Digest) {
        self.next_round_at.lock().expect("next round").remove(&db);
        self.wake.notify_one();
    }

    /// The window of time now.
    pub fn current_window(&self) -> u64 {
        window_of(unix_secs(), self.window_secs)
    }

    /// Marks a round of `db` as started when one is due and none runs. Returns true
    /// when the caller must run it.
    pub fn start_round_if_due(&self, db: Digest, now: Instant) -> bool {
        let due = self
            .next_round_at
            .lock()
            .expect("next round")
            .get(&db)
            .is_none_or(|at| *at <= now);
        due && self.rounds_running.lock().expect("rounds").insert(db)
    }

    /// Marks the round of `db` as ended. After a round that succeeded for
    /// `round_window` (the window that it read and wrote), the next one comes in the
    /// window after it, after a random delay of up to half a window: a round that
    /// ended in a later window does not skip that window. After a failure (`None`),
    /// the next round comes after a quarter of a window.
    pub fn end_round(&self, db: Digest, round_window: Option<u64>) {
        let window = Duration::from_secs(self.window_secs);
        let wait = match round_window {
            Some(round_window) => {
                wait_until_window_after(round_window, self.window_secs, unix_ms_now())
                    + random_below(window / 2)
            }
            None => (window / 4).max(Duration::from_secs(1)),
        };
        self.next_round_at
            .lock()
            .expect("next round")
            .insert(db, Instant::now() + wait);
        self.rounds_running.lock().expect("rounds").remove(&db);
    }

    /// Marks the round of `db` as ended because the node went offline: it does not
    /// count as a read, and the next round comes as soon as the node is online.
    pub fn end_round_cut_by_offline(&self, db: Digest) {
        self.next_round_at.lock().expect("next round").remove(&db);
        self.rounds_running.lock().expect("rounds").remove(&db);
    }

    /// Marks the round of a join with the id only as ended while no holder brought
    /// the genesis yet. The next read comes after [`WAITING_JOIN_FIRST_RETRY`], then
    /// after twice as long each time, at most a quarter of a window: a holder that
    /// announced just after the first read is found within minutes, not in the next
    /// window.
    pub fn end_waiting_join_round(&self, db: Digest) {
        let reads = {
            let mut reads = self.waiting_join_reads.lock().expect("waiting join reads");
            let count = reads.entry(db).or_insert(0);
            *count = count.saturating_add(1);
            *count
        };
        self.next_round_at
            .lock()
            .expect("next round")
            .insert(db, Instant::now() + self.waiting_join_wait(reads));
        self.rounds_running.lock().expect("rounds").remove(&db);
    }

    fn waiting_join_wait(&self, reads: u32) -> Duration {
        let longest = (Duration::from_secs(self.window_secs) / 4).max(WAITING_JOIN_FIRST_RETRY);
        WAITING_JOIN_FIRST_RETRY
            .saturating_mul(2u32.saturating_pow(reads.saturating_sub(1).min(16)))
            .min(longest)
    }

    /// Forgets the schedule, the time of the last read and the count of the reads of
    /// a waiting join of the databases that no longer need rounds.
    pub fn keep_schedule_of(&self, needed: &[Digest]) {
        self.next_round_at
            .lock()
            .expect("next round")
            .retain(|db, _| needed.contains(db));
        self.last_read_ms
            .lock()
            .expect("last read")
            .retain(|db, _| needed.contains(db));
        self.waiting_join_reads
            .lock()
            .expect("waiting join reads")
            .retain(|db, _| needed.contains(db));
    }

    async fn client(&self) -> Result<AsyncDht, String> {
        let mut client = self.client.lock().await;
        if let Some(running) = client.as_ref() {
            return Ok(running.clone());
        }
        let bootstrap = self.bootstrap.clone();
        let started = tokio::time::timeout(
            CLIENT_START_TIMEOUT,
            tokio::task::spawn_blocking(move || start_client(bootstrap)),
        )
        .await
        .map_err(|_| "the DHT client did not start in time".to_owned())?
        .map_err(|e| format!("the DHT client: {e}"))??;
        *client = Some(started.clone());
        Ok(started)
    }

    /// Stops the DHT client, if it runs: no database needs it now, or the node is
    /// offline. Returns true when a client ran.
    pub async fn stop_client(&self) -> bool {
        self.client.lock().await.take().is_some()
    }

    /// Reads the item of `db` in `window`.
    pub async fn read(&self, db: &Digest, window: u64) -> Result<WindowRead, String> {
        let client = self.client().await?;
        let keys = WindowKeys::of(db, window);
        let Some(found) = client
            .get_mutable_most_recent(&keys.public_key(), None)
            .await
        else {
            return Ok(WindowRead::default());
        };
        Ok(WindowRead {
            item: PublicItem::open(&keys.seal, found.value()),
            seq: Some(found.seq()),
        })
    }

    /// Writes `item` for `db` in `window` with the sequence number `seq`, in place of
    /// the item with the sequence number `replaced_seq`. Peers are dropped from the
    /// end of the item as necessary to fit.
    pub async fn write(
        &self,
        db: &Digest,
        window: u64,
        item: &PublicItem,
        seq: i64,
        replaced_seq: Option<i64>,
    ) -> Result<(), WriteFailure> {
        let client = self.client().await.map_err(WriteFailure::Other)?;
        let keys = WindowKeys::of(db, window);
        let (sealed, _) = item
            .seal_to_fit(&keys.seal)
            .ok_or_else(|| WriteFailure::Other("the item does not fit 1000 bytes".into()))?;
        let mutable = MutableItem::new(keys.signing, &sealed, seq, None);
        match client.put_mutable(mutable, replaced_seq).await {
            Ok(_) => Ok(()),
            Err(PutMutableError::Concurrency(
                ConcurrencyError::NotMostRecent
                | ConcurrencyError::CasFailed
                | ConcurrencyError::ConflictRisk,
            )) => Err(WriteFailure::Conflict),
            Err(other) => Err(WriteFailure::Other(other.to_string())),
        }
    }
}

fn start_client(bootstrap: Option<Vec<String>>) -> Result<AsyncDht, String> {
    let mut builder = Dht::builder();
    if let Some(entry_points) = bootstrap {
        let all_loopback = !entry_points.is_empty()
            && entry_points.iter().all(|point| {
                point
                    .parse::<SocketAddr>()
                    .is_ok_and(|socket| socket.ip().is_loopback())
            });
        if all_loopback {
            builder.bind_address(Ipv4Addr::LOCALHOST);
        }
        builder.bootstrap(&entry_points);
    }
    builder
        .build()
        .map(Dht::as_async)
        .map_err(|e| format!("the DHT client: {e}"))
}

/// Reads `SAMEROOT_DHT_BOOTSTRAP`: a comma list of `host:port`.
pub fn bootstrap_from_env_value(value: Option<&str>) -> Option<Vec<String>> {
    let entry_points: Vec<String> = value?
        .split(',')
        .map(str::trim)
        .filter(|point| !point.is_empty())
        .map(str::to_owned)
        .collect();
    (!entry_points.is_empty()).then_some(entry_points)
}

/// Reads `SAMEROOT_DHT_WINDOW_SECS`, for tests: a window of other length.
pub fn window_secs_from_env_value(value: Option<&str>) -> u64 {
    value
        .and_then(|secs| secs.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_WINDOW_SECS)
}

/// How long from `now_ms` until the start of the window after `round_window`; zero
/// when that window started already.
fn wait_until_window_after(round_window: u64, window_secs: u64, now_ms: u64) -> Duration {
    let next_window_start_ms = round_window
        .saturating_add(1)
        .saturating_mul(window_secs.max(1).saturating_mul(1000));
    Duration::from_millis(next_window_start_ms.saturating_sub(now_ms))
}

fn unix_ms_now() -> u64 {
    sameroot_core::now_ms()
}

fn unix_secs() -> u64 {
    unix_ms_now() / 1000
}

fn random_below(limit: Duration) -> Duration {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let limit_ms = limit.as_millis().max(1) as u64;
    Duration::from_millis(u64::from_be_bytes(bytes) % limit_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(seed: u8) -> Digest {
        Digest([seed; 32])
    }

    fn item_with_peers(count: usize) -> PublicItem {
        PublicItem {
            writer: [1; 32],
            writer_contact: Some(contact_of(
                Some("https://relay.example.org./"),
                &["192.0.2.1:7000".to_owned()],
            )),
            peers: (0..count).map(|i| [i as u8 + 2; 32]).collect(),
        }
    }

    fn scratch_home(name: &str) -> PathBuf {
        let home =
            std::env::temp_dir().join(format!("sameroot-public-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    #[test]
    fn a_waiting_join_reads_again_soon_then_less_often() {
        let discovery =
            PublicDiscovery::load(&scratch_home("waits"), DEFAULT_WINDOW_SECS, None).unwrap();
        let waits: Vec<u64> = (1..=6)
            .map(|reads| discovery.waiting_join_wait(reads).as_secs())
            .collect();
        assert_eq!(waits, vec![15, 30, 60, 120, 150, 150]);
    }

    #[test]
    fn a_new_join_of_the_same_database_starts_its_waits_again() {
        let home = scratch_home("rejoin");
        let discovery = PublicDiscovery::load(&home, DEFAULT_WINDOW_SECS, None).unwrap();
        let db = database(40);
        discovery.add_pending_join(db).unwrap();
        for _ in 0..4 {
            assert!(discovery.start_round_if_due(db, Instant::now()));
            discovery.end_waiting_join_round(db);
            discovery.round_now(db);
        }
        assert_eq!(
            discovery.waiting_join_reads.lock().unwrap().get(&db),
            Some(&4)
        );
        assert!(discovery.end_pending_join(&db).unwrap());
        assert!(!discovery.is_pending_join(&db));
        discovery.add_pending_join(db).unwrap();
        assert!(discovery.is_pending_join(&db));
        assert_eq!(discovery.waiting_join_reads.lock().unwrap().get(&db), None);
        assert!(discovery.start_round_if_due(db, Instant::now()));
        discovery.end_waiting_join_round(db);
        assert_eq!(
            discovery.waiting_join_reads.lock().unwrap().get(&db),
            Some(&1)
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_round_cut_by_offline_does_not_count_and_comes_again_at_once() {
        let home = scratch_home("offline-round");
        let discovery = PublicDiscovery::load(&home, DEFAULT_WINDOW_SECS, None).unwrap();
        let db = database(41);
        assert!(discovery.start_round_if_due(db, Instant::now()));
        assert!(!discovery.start_round_if_due(db, Instant::now()));
        discovery.end_round_cut_by_offline(db);
        assert_eq!(discovery.waiting_join_reads.lock().unwrap().get(&db), None);
        assert!(discovery.start_round_if_due(db, Instant::now()));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_schedule_forgets_every_trace_of_a_database_that_needs_no_rounds() {
        let home = scratch_home("prune");
        let discovery = PublicDiscovery::load(&home, DEFAULT_WINDOW_SECS, None).unwrap();
        let (kept, dropped) = (database(42), database(43));
        for db in [kept, dropped] {
            assert!(discovery.start_round_if_due(db, Instant::now()));
            discovery.note_read(db, 1);
            discovery.end_waiting_join_round(db);
        }
        discovery.keep_schedule_of(&[kept]);
        assert!(discovery.last_read_ms(&kept).is_some());
        assert!(discovery.last_read_ms(&dropped).is_none());
        assert!(
            discovery
                .waiting_join_reads
                .lock()
                .unwrap()
                .contains_key(&kept)
        );
        assert!(
            !discovery
                .waiting_join_reads
                .lock()
                .unwrap()
                .contains_key(&dropped)
        );
        assert!(
            !discovery
                .next_round_at
                .lock()
                .unwrap()
                .contains_key(&dropped)
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_next_round_comes_in_the_window_after_the_one_that_the_round_wrote() {
        let window_ms = DEFAULT_WINDOW_SECS * 1000;
        assert_eq!(
            wait_until_window_after(5, DEFAULT_WINDOW_SECS, 5 * window_ms),
            Duration::from_millis(window_ms)
        );
        assert_eq!(
            wait_until_window_after(5, DEFAULT_WINDOW_SECS, 6 * window_ms - 1),
            Duration::from_millis(1)
        );
        assert_eq!(
            wait_until_window_after(5, DEFAULT_WINDOW_SECS, 6 * window_ms + 30_000),
            Duration::ZERO,
            "a round that ended in the next window does not skip it"
        );
    }

    #[test]
    fn a_window_is_ten_minutes_by_default() {
        assert_eq!(window_of(0, DEFAULT_WINDOW_SECS), 0);
        assert_eq!(window_of(599, DEFAULT_WINDOW_SECS), 0);
        assert_eq!(window_of(600, DEFAULT_WINDOW_SECS), 1);
        assert_eq!(window_secs_from_env_value(None), DEFAULT_WINDOW_SECS);
        assert_eq!(window_secs_from_env_value(Some("0")), DEFAULT_WINDOW_SECS);
        assert_eq!(window_secs_from_env_value(Some("5")), 5);
    }

    #[test]
    fn the_keys_of_a_window_come_from_the_database_and_the_window() {
        let db = database(3);
        let keys = WindowKeys::of(&db, 7);
        let mut input = db.0.to_vec();
        input.extend_from_slice(&7u64.to_be_bytes());
        assert_eq!(
            keys.signing.to_bytes(),
            blake3::derive_key("sameroot 1 discovery key", &input)
        );
        assert_eq!(
            keys.seal,
            blake3::derive_key("sameroot 1 discovery seal", &input)
        );
        assert_eq!(keys.public_key(), WindowKeys::of(&db, 7).public_key());
        assert_ne!(keys.public_key(), WindowKeys::of(&db, 8).public_key());
        assert_ne!(
            keys.public_key(),
            WindowKeys::of(&database(4), 7).public_key()
        );
        assert_ne!(keys.seal, WindowKeys::of(&db, 8).seal);
        assert_ne!(keys.seal, keys.signing.to_bytes());
    }

    #[test]
    fn an_item_round_trips_through_its_seal() {
        let keys = WindowKeys::of(&database(5), 1);
        let item = item_with_peers(3);
        let (sealed, fitted) = item.seal_to_fit(&keys.seal).unwrap();
        assert_eq!(fitted, item);
        assert_eq!(PublicItem::open(&keys.seal, &sealed), Some(item.clone()));
        let (sealed_again, _) = item.seal_to_fit(&keys.seal).unwrap();
        assert_ne!(sealed, sealed_again, "each seal has its own nonce");
        assert!(item.names(&[1; 32]) && item.names(&[2; 32]) && !item.names(&[99; 32]));
    }

    #[test]
    fn a_party_without_the_database_id_cannot_open_an_item() {
        let item = item_with_peers(2);
        let keys = WindowKeys::of(&database(6), 1);
        let (sealed, _) = item.seal_to_fit(&keys.seal).unwrap();
        assert!(PublicItem::open(&WindowKeys::of(&database(7), 1).seal, &sealed).is_none());
        assert!(PublicItem::open(&WindowKeys::of(&database(6), 2).seal, &sealed).is_none());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(PublicItem::open(&keys.seal, &tampered).is_none());
        assert!(PublicItem::open(&keys.seal, &sealed[..NONCE_BYTES]).is_none());
        assert!(
            !sealed
                .windows(32)
                .any(|window| window == [1; 32] || window == database(6).0)
        );
    }

    #[test]
    fn peers_are_dropped_from_the_end_until_the_item_fits() {
        let keys = WindowKeys::of(&database(8), 1);
        let long_relay = format!("https://{}.example.org/", "r".repeat(200));
        let mut item = item_with_peers(40);
        item.writer_contact = Some(contact_of(
            Some(&long_relay),
            &[
                "[2001:db8::1]:65000".to_owned(),
                "[2001:db8::2]:65000".to_owned(),
                "[2001:db8::3]:65000".to_owned(),
                "[2001:db8::4]:65000".to_owned(),
            ],
        ));
        let (sealed, fitted) = item.seal_to_fit(&keys.seal).unwrap();
        assert!(sealed.len() <= MAX_ITEM_BYTES);
        assert!(fitted.peers.len() < MAX_NAMED_PEERS);
        assert_eq!(fitted.peers[..], item.peers[..fitted.peers.len()]);
        let mut one_more = fitted.clone();
        one_more.peers.push(item.peers[fitted.peers.len()]);
        assert!(NONCE_BYTES + one_more.encode().len() + TAG_BYTES > MAX_ITEM_BYTES);
        assert_eq!(PublicItem::open(&keys.seal, &sealed), Some(fitted));

        let without_contact = PublicItem {
            writer_contact: None,
            ..item_with_peers(40)
        };
        let (sealed, fitted) = without_contact.seal_to_fit(&keys.seal).unwrap();
        assert_eq!(fitted.peers.len(), MAX_NAMED_PEERS);
        assert!(sealed.len() <= MAX_ITEM_BYTES);
    }

    #[test]
    fn an_item_that_cannot_fit_is_not_sealed() {
        let mut item = item_with_peers(0);
        item.writer_contact = Some(Value::Text("x".repeat(MAX_ITEM_BYTES)));
        assert!(item.seal_to_fit(&[0; 32]).is_none());
    }

    #[test]
    fn merged_peers_put_the_old_writer_first_and_never_the_own_endpoint() {
        let own = [9; 32];
        let replaced = PublicItem {
            writer: [1; 32],
            writer_contact: None,
            peers: vec![[2; 32], own, [3; 32]],
        };
        assert_eq!(
            merged_peers(Some(&replaced), &[[3; 32], [4; 32], own], &own),
            vec![[1; 32], [3; 32], [4; 32], [2; 32]]
        );
        assert_eq!(merged_peers(None, &[[4; 32], [4; 32]], &own), vec![[4; 32]]);
    }

    #[test]
    fn the_contact_of_an_item_has_four_addresses_and_loopback_last() {
        let addrs: Vec<String> = [
            "127.0.0.1:1",
            "[fe80::1]:2",
            "192.0.2.1:3",
            "192.0.2.2:4",
            "[2001:db8::1]:5",
            "198.51.100.1:6",
        ]
        .iter()
        .map(|a| a.to_string())
        .collect();
        assert_eq!(
            announced_contact(Some("https://relay.example.org./"), &addrs),
            contact_of(
                Some("https://relay.example.org./"),
                &[
                    "192.0.2.1:3".to_owned(),
                    "192.0.2.2:4".to_owned(),
                    "[2001:db8::1]:5".to_owned(),
                    "198.51.100.1:6".to_owned(),
                ]
            )
        );
    }

    #[test]
    fn the_holders_of_an_item_are_the_writer_with_its_contact_and_the_peers_by_id() {
        let db = database(12);
        let endpoint = |seed: u8| iroh::SecretKey::from_bytes(&[seed; 32]).public();
        let item = PublicItem {
            writer: *endpoint(20).as_bytes(),
            writer_contact: Some(contact_of(None, &["192.0.2.1:7000".to_owned()])),
            peers: vec![*endpoint(21).as_bytes()],
        };
        let holders = holders_named_in(&db, &item);
        assert_eq!(holders.len(), 2);
        assert_eq!(holders[0].endpoint, endpoint(20).to_string());
        assert_eq!(holders[0].addrs, vec!["192.0.2.1:7000".to_owned()]);
        assert_eq!(holders[1].endpoint, endpoint(21).to_string());
        assert!(holders[1].addrs.is_empty() && holders[1].relay.is_none());
        assert!(holders.iter().all(|h| h.db == db.to_hex()));

        let without_contact = PublicItem {
            writer_contact: Some(Value::Text("not a contact".into())),
            ..item
        };
        let holders = holders_named_in(&db, &without_contact);
        assert_eq!(holders[0].endpoint, endpoint(20).to_string());
        assert!(holders[0].addrs.is_empty());
    }

    #[test]
    fn a_database_set_survives_a_reload() {
        let dir = std::env::temp_dir().join(format!("sameroot-public-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("public");
        let _ = std::fs::remove_file(&path);
        let mut set = DatabaseSet::load(path.clone()).unwrap();
        assert!(set.set(database(1), true).unwrap());
        assert!(!set.set(database(1), true).unwrap());
        assert!(set.set(database(2), true).unwrap());
        assert!(set.set(database(2), false).unwrap());
        let reloaded = DatabaseSet::load(path).unwrap();
        assert_eq!(reloaded.ids(), vec![database(1)]);
        assert!(reloaded.contains(&database(1)) && !reloaded.contains(&database(2)));
    }

    #[test]
    fn a_failed_save_leaves_the_set_as_it_was_and_a_retry_saves() {
        let dir = scratch_home("failed-save");
        let missing_dir = dir.join("missing");
        let mut set = DatabaseSet::load(missing_dir.join("public")).unwrap();
        assert!(set.set(database(1), true).is_err());
        assert!(!set.contains(&database(1)));
        std::fs::create_dir_all(&missing_dir).unwrap();
        assert!(set.set(database(1), true).unwrap(), "a retry saves");
        assert_eq!(
            DatabaseSet::load(missing_dir.join("public")).unwrap().ids(),
            vec![database(1)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_set_file_that_cannot_be_read_is_an_error_not_an_empty_set() {
        let dir = scratch_home("unreadable");
        assert!(DatabaseSet::load(dir.clone()).is_err());
        assert!(PublicDiscovery::load(&dir.join("no-such-home"), 600, None).is_ok());
        std::fs::create_dir_all(dir.join("public")).unwrap();
        assert!(PublicDiscovery::load(&dir, 600, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_bootstrap_list_is_a_comma_list() {
        assert_eq!(bootstrap_from_env_value(None), None);
        assert_eq!(bootstrap_from_env_value(Some(" , ")), None);
        assert_eq!(
            bootstrap_from_env_value(Some("127.0.0.1:1, 127.0.0.1:2")),
            Some(vec!["127.0.0.1:1".to_owned(), "127.0.0.1:2".to_owned()])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_item_goes_through_a_local_testnet_and_only_its_keys_find_it() {
        let testnet = tokio::task::spawn_blocking(|| {
            mainline::Testnet::builder(10)
                .bind_address(Ipv4Addr::LOCALHOST)
                .build()
                .unwrap()
        })
        .await
        .unwrap();
        let home = std::env::temp_dir().join(format!("sameroot-dht-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let discovery = PublicDiscovery::load(&home, 600, Some(testnet.bootstrap.clone())).unwrap();
        let (db, other_db) = (database(10), database(11));
        let window = discovery.current_window();
        assert!(discovery.read(&db, window).await.unwrap().item.is_none());

        let first = item_with_peers(1);
        discovery
            .write(&db, window, &first, 100, None)
            .await
            .unwrap();
        let read = discovery.read(&db, window).await.unwrap();
        assert_eq!(read.item, Some(first.clone()));
        assert_eq!(read.seq, Some(100));

        let stale = item_with_peers(2);
        assert!(matches!(
            discovery.write(&db, window, &stale, 50, None).await,
            Err(WriteFailure::Conflict)
        ));
        let newer = item_with_peers(2);
        discovery
            .write(&db, window, &newer, 200, Some(100))
            .await
            .unwrap();
        assert_eq!(discovery.read(&db, window).await.unwrap().item, Some(newer));

        assert!(
            discovery
                .read(&other_db, window)
                .await
                .unwrap()
                .seq
                .is_none()
        );
        assert!(discovery.read(&db, window + 1).await.unwrap().seq.is_none());
        discovery.stop_client().await;
        let _ = std::fs::remove_dir_all(&home);
    }
}
