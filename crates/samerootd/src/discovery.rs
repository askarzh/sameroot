//! Discovery of the nodes that hold a database (design 0005): the settings, the
//! contact that a node says in `hello`, the table of known peers, the back-off of
//! failed dials, and the refusals of local endpoints.
//!
//! The table lives in the file `known` of the home directory, one line per peer:
//! `<db hex> <source> <last session ms> <invite>`. Bad lines are skipped.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use iroh::EndpointId;
use sameroot_core::Digest;
use sameroot_core::cbor::{Map, Value};
use sameroot_rpc::Invite;
use sameroot_sync::OfferedPeer;

/// Most known peers kept for one database; the one with the oldest session goes.
pub const MAX_KNOWN_PER_DATABASE: usize = 64;
/// Least time between two writes of the table when only session times changed.
pub const SESSION_TIME_SAVE_INTERVAL_MS: u64 = 60_000;
/// Least time between two writes of the table when entries changed.
pub const ENTRY_SAVE_INTERVAL_MS: u64 = 10_000;
/// Most addresses in a contact; a contact with more gives no invite.
pub const MAX_CONTACT_ADDRESSES: usize = 16;
/// Longest relay URL in a contact; a contact with a longer one gives no invite.
pub const MAX_CONTACT_RELAY_LENGTH: usize = 256;
/// How long a known peer is skipped after its first failed dial.
pub const FIRST_DIAL_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// The longest time a known peer is skipped after failed dials.
pub const MAX_DIAL_BACKOFF: Duration = Duration::from_secs(3600);
/// Most endpoints that the dial back-off remembers; above it, the expired ones go.
pub const MAX_DIAL_BACKOFF_ENTRIES: usize = 4096;

/// Which kinds of discovery run (`SAMEROOT_DISCOVERY`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoverySettings {
    /// Exchange peers with the peers of each session (design 0005 §5).
    pub exchange: bool,
    /// Find holders in the local network (design 0005 §6).
    pub local: bool,
}

impl DiscoverySettings {
    /// Reads a comma list of `exchange` and `local`. No value, or an empty one,
    /// means both; `none` means neither. Returns the words it does not know, for a
    /// warning.
    pub fn from_env_value(value: Option<&str>) -> (DiscoverySettings, Vec<String>) {
        let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
            return (
                DiscoverySettings {
                    exchange: true,
                    local: true,
                },
                Vec::new(),
            );
        };
        let mut settings = DiscoverySettings {
            exchange: false,
            local: false,
        };
        let mut unknown = Vec::new();
        for word in value.split(',').map(str::trim).filter(|w| !w.is_empty()) {
            match word {
                "exchange" => settings.exchange = true,
                "local" => settings.local = true,
                "none" => {}
                other => unknown.push(other.to_owned()),
            }
        }
        (settings, unknown)
    }
}

/// The contact that a node says in `hello`: `{relay?: text, addrs: [text]}`, the
/// data of an invite without the database.
pub fn contact_of(relay: Option<&str>, addrs: &[String]) -> Value {
    let mut contact = Map::new();
    if let Some(relay) = relay {
        contact.insert("relay", Value::Text(relay.to_owned()));
    }
    contact.insert(
        "addrs",
        Value::Array(addrs.iter().map(|a| Value::Text(a.clone())).collect()),
    );
    Value::Map(contact)
}

/// An invite to `db` through an offered peer; `None` for an endpoint id that is not
/// valid, or a contact that is not the map of [`contact_of`], has more than
/// [`MAX_CONTACT_ADDRESSES`] addresses, or a relay longer than
/// [`MAX_CONTACT_RELAY_LENGTH`].
pub fn invite_from_offer(db: &Digest, peer: &OfferedPeer) -> Option<Invite> {
    let endpoint = EndpointId::from_bytes(&peer.endpoint).ok()?;
    let Value::Map(contact) = &peer.contact else {
        return None;
    };
    let relay = match contact.get("relay") {
        None => None,
        Some(Value::Text(relay)) if relay.len() <= MAX_CONTACT_RELAY_LENGTH => Some(relay.clone()),
        Some(_) => return None,
    };
    let addrs = match contact.get("addrs") {
        None => Vec::new(),
        Some(Value::Array(items)) if items.len() <= MAX_CONTACT_ADDRESSES => items
            .iter()
            .map(|item| match item {
                Value::Text(addr) => Some(addr.clone()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    Some(Invite {
        db: db.to_hex(),
        endpoint: endpoint.to_string(),
        relay,
        addrs,
    })
}

/// The offer of a peer of `db` as this node passes it on: only a contact that gives
/// an invite, written again in the normal form of [`contact_of`]. A contact with
/// other keys or deep nesting never reaches a third node.
pub fn offer_in_normal_form(db: &Digest, peer: &OfferedPeer) -> Option<OfferedPeer> {
    let invite = invite_from_offer(db, peer)?;
    Some(OfferedPeer {
        endpoint: peer.endpoint,
        contact: contact_of(invite.relay.as_deref(), &invite.addrs),
    })
}

/// Known peers whose dial failed: each is skipped for a time that starts at
/// [`FIRST_DIAL_BACKOFF`] and doubles with each failure up to [`MAX_DIAL_BACKOFF`],
/// so that other candidates get their turn. A dial that succeeds clears it.
#[derive(Default)]
pub struct DialBackoff {
    failures_by_endpoint: HashMap<String, (u32, Instant)>,
}

impl DialBackoff {
    /// True while `endpoint` is skipped.
    pub fn is_waiting(&self, endpoint: &str, now: Instant) -> bool {
        self.failures_by_endpoint
            .get(endpoint)
            .is_some_and(|(_, retry_at)| now < *retry_at)
    }

    /// Notes a failed dial of `endpoint` at `now`.
    pub fn record_failure(&mut self, endpoint: &str, now: Instant) {
        if self.failures_by_endpoint.len() >= MAX_DIAL_BACKOFF_ENTRIES {
            self.failures_by_endpoint
                .retain(|_, (_, retry_at)| now < *retry_at);
        }
        let failures = self
            .failures_by_endpoint
            .get(endpoint)
            .map_or(0, |(count, _)| *count)
            .saturating_add(1);
        let wait = FIRST_DIAL_BACKOFF
            .saturating_mul(2u32.saturating_pow(failures.saturating_sub(1).min(16)))
            .min(MAX_DIAL_BACKOFF);
        self.failures_by_endpoint
            .insert(endpoint.to_owned(), (failures, now + wait));
    }

    /// Notes a dial of `endpoint` that succeeded.
    pub fn record_success(&mut self, endpoint: &str) {
        self.failures_by_endpoint.remove(endpoint);
    }
}

/// How long a local endpoint that refused a blind opening for a database is not
/// tried again for it.
pub const LOCAL_REFUSAL_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Local endpoints that refused a blind opening, by database, with the time of the
/// refusal. A refusal ends after [`LOCAL_REFUSAL_LIFETIME`]: a busy holder can answer
/// as a stranger, and a node can join the database later.
#[derive(Default)]
pub struct LocalRefusals {
    refused_at: HashMap<(EndpointId, Digest), Instant>,
}

impl LocalRefusals {
    /// True while `endpoint` counts as not a holder of `db`.
    pub fn is_refused(&self, endpoint: &EndpointId, db: &Digest, now: Instant) -> bool {
        self.refused_at
            .get(&(*endpoint, *db))
            .is_some_and(|at| now.saturating_duration_since(*at) < LOCAL_REFUSAL_LIFETIME)
    }

    /// Notes a refusal of `db` by `endpoint` at `now`, and forgets the ones that
    /// ended.
    pub fn record(&mut self, endpoint: EndpointId, db: Digest, now: Instant) {
        self.refused_at
            .retain(|_, at| now.saturating_duration_since(*at) < LOCAL_REFUSAL_LIFETIME);
        self.refused_at.insert((endpoint, db), now);
    }

    /// Forgets every refusal of `endpoint`.
    pub fn forget(&mut self, endpoint: &EndpointId) {
        self.refused_at.retain(|(known, _), _| known != endpoint);
    }
}

/// How a known peer was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// A peer of a peer named it (design 0005 §5).
    Exchange,
    /// mDNS found it in the local network, and it showed that it holds the database
    /// (design 0005 §6).
    Local,
    /// An item in the public DHT named it (design 0005 §7.2). Dialled only with the
    /// blind opening.
    Public,
}

impl Source {
    /// The name in the table file and in `status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Exchange => "exchange",
            Source::Local => "local",
            Source::Public => "public",
        }
    }

    /// The source with this name.
    pub fn parse(name: &str) -> Option<Source> {
        match name {
            "exchange" => Some(Source::Exchange),
            "local" => Some(Source::Local),
            "public" => Some(Source::Public),
            _ => None,
        }
    }
}

/// The 32 bytes that open a stream to a peer found by discovery, in place of the
/// database id (design 0005 §4). Only a holder of the database can compute them, and
/// they are bound to the two endpoints.
pub fn blind_opening(db: &Digest, dialer: &[u8; 32], acceptor: &[u8; 32]) -> [u8; 32] {
    derive_for_pair("sameroot 1 open", db, dialer, acceptor)
}

/// The 32 bytes that an acceptor sends back after it matched a [`blind_opening`]: the
/// proof that it holds the database, before the dialler says the database id.
pub fn blind_reply(db: &Digest, acceptor: &[u8; 32], dialer: &[u8; 32]) -> [u8; 32] {
    derive_for_pair("sameroot 1 open reply", db, acceptor, dialer)
}

fn derive_for_pair(context: &str, db: &Digest, first: &[u8; 32], second: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(96);
    input.extend_from_slice(&db.0);
    input.extend_from_slice(first);
    input.extend_from_slice(second);
    Digest::derive(context, &input).0
}

/// An invite to `db` through an endpoint that the local network announced.
pub fn invite_from_address(db: &Digest, addr: &iroh::EndpointAddr) -> Invite {
    Invite {
        db: db.to_hex(),
        endpoint: addr.id.to_string(),
        relay: addr.relay_urls().next().map(|u| u.to_string()),
        addrs: addr.ip_addrs().map(|a| a.to_string()).collect(),
    }
}

/// A peer that holds a database, and how to reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownPeer {
    /// How to reach it, as an invite to the database.
    pub invite: Invite,
    /// How it was found.
    pub source: Source,
    /// When this node last had a session with it (0: never).
    pub last_session_ms: u64,
}

/// The known peers of each database, kept in a file.
pub struct KnownPeers {
    path: PathBuf,
    by_database: BTreeMap<String, Vec<KnownPeer>>,
    entries_changed: bool,
    times_changed: bool,
    saved_at_ms: u64,
}

impl KnownPeers {
    /// Reads the table; a missing file is an empty table, and bad lines are skipped.
    pub fn load(path: PathBuf) -> KnownPeers {
        let mut by_database: BTreeMap<String, Vec<KnownPeer>> = BTreeMap::new();
        for line in std::fs::read_to_string(&path).unwrap_or_default().lines() {
            let mut fields = line.splitn(4, ' ');
            let (Some(db), Some(source), Some(time), Some(invite)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let (Some(source), Ok(last_session_ms), Ok(invite)) = (
                Source::parse(source),
                time.parse::<u64>(),
                Invite::parse(invite),
            ) else {
                continue;
            };
            if Digest::from_hex(db).is_none() || invite.db != db {
                continue;
            }
            by_database
                .entry(db.to_owned())
                .or_default()
                .push(KnownPeer {
                    invite,
                    source,
                    last_session_ms,
                });
        }
        KnownPeers {
            path,
            by_database,
            entries_changed: false,
            times_changed: false,
            saved_at_ms: 0,
        }
    }

    /// Adds a peer of `db` that another peer named. Never adds `own_endpoint`. A
    /// named contact replaces the stored one only while this node never had a
    /// session with that peer: a hostile peer cannot spoil a contact that works.
    /// When the database has [`MAX_KNOWN_PER_DATABASE`] peers, the one with the
    /// oldest session goes. Returns true when the table changed.
    pub fn add(&mut self, db: &Digest, invite: Invite, source: Source, own_endpoint: &str) -> bool {
        if invite.endpoint == own_endpoint || invite.db != db.to_hex() {
            return false;
        }
        let peers = self.by_database.entry(db.to_hex()).or_default();
        if let Some(known) = peers
            .iter_mut()
            .find(|p| p.invite.endpoint == invite.endpoint)
        {
            if known.invite == invite || known.last_session_ms > 0 {
                return false;
            }
            known.invite = invite;
            self.entries_changed = true;
            return true;
        }
        if peers.len() >= MAX_KNOWN_PER_DATABASE
            && let Some(oldest) = peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_session_ms)
                .map(|(i, _)| i)
        {
            peers.remove(oldest);
        }
        peers.push(KnownPeer {
            invite,
            source,
            last_session_ms: 0,
        });
        self.entries_changed = true;
        true
    }

    /// Adds a peer of `db` only when the table has no entry for its endpoint: the
    /// item that named it is not signed by that peer, so it never replaces a
    /// contact. Returns true when the table changed.
    pub fn add_if_unknown(
        &mut self,
        db: &Digest,
        invite: Invite,
        source: Source,
        own_endpoint: &str,
    ) -> bool {
        let already_known = self
            .by_database
            .get(&db.to_hex())
            .is_some_and(|peers| peers.iter().any(|p| p.invite.endpoint == invite.endpoint));
        !already_known && self.add(db, invite, source, own_endpoint)
    }

    /// Stores the contact that a known peer of `db` said itself, in a session with
    /// this node. It replaces any contact that another peer named.
    pub fn update_from_session(&mut self, db: &Digest, invite: Invite) {
        if let Some(known) = self.by_database.get_mut(&db.to_hex()).and_then(|peers| {
            peers
                .iter_mut()
                .find(|p| p.invite.endpoint == invite.endpoint)
        }) && known.invite != invite
        {
            known.invite = invite;
            self.entries_changed = true;
        }
    }

    /// Notes a session with a known peer of `db` now.
    pub fn mark_session(&mut self, db: &Digest, endpoint: &str, now_ms: u64) {
        if let Some(known) = self
            .by_database
            .get_mut(&db.to_hex())
            .and_then(|peers| peers.iter_mut().find(|p| p.invite.endpoint == endpoint))
            && known.last_session_ms < now_ms
        {
            known.last_session_ms = now_ms;
            self.times_changed = true;
        }
    }

    /// The known peers of `db`.
    pub fn for_db(&self, db: &Digest) -> Vec<KnownPeer> {
        self.by_database
            .get(&db.to_hex())
            .cloned()
            .unwrap_or_default()
    }

    /// How many known peers of `db` each source found.
    pub fn count_by_source(&self, db: &Digest) -> Vec<(Source, u64)> {
        let mut counts: BTreeMap<Source, u64> = BTreeMap::new();
        for peer in self.by_database.get(&db.to_hex()).into_iter().flatten() {
            *counts.entry(peer.source).or_default() += 1;
        }
        counts.into_iter().collect()
    }

    /// Gives the successor `child` the known peers of `parent`: a successor is found
    /// where its parent was.
    pub fn copy_to_successor(&mut self, parent: &Digest, child: &Digest) {
        for peer in self.for_db(parent) {
            let mut invite = peer.invite;
            invite.db = child.to_hex();
            let endpoint = invite.endpoint.clone();
            self.add(child, invite, peer.source, "");
            self.mark_session(child, &endpoint, peer.last_session_ms);
        }
    }

    /// Writes the table when entries changed and [`ENTRY_SAVE_INTERVAL_MS`] passed
    /// since the last write, or when only session times changed and
    /// [`SESSION_TIME_SAVE_INTERVAL_MS`] passed. Call it again later: a change that is
    /// not due yet stays pending.
    pub fn save_if_due(&mut self, now_ms: u64) -> std::io::Result<()> {
        let since_last_write = now_ms.saturating_sub(self.saved_at_ms);
        let entries_due = self.entries_changed && since_last_write >= ENTRY_SAVE_INTERVAL_MS;
        let times_due = self.times_changed && since_last_write >= SESSION_TIME_SAVE_INTERVAL_MS;
        if !entries_due && !times_due {
            return Ok(());
        }
        let mut body = String::new();
        for (db, peers) in &self.by_database {
            for peer in peers {
                body.push_str(&format!(
                    "{db} {} {} {}\n",
                    peer.source.as_str(),
                    peer.last_session_ms,
                    peer.invite.render()
                ));
            }
        }
        let aside = self.path.with_extension("tmp");
        {
            let mut file = std::fs::File::create(&aside)?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&aside, &self.path)?;
        self.entries_changed = false;
        self.times_changed = false;
        self.saved_at_ms = now_ms;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(seed: u8) -> Digest {
        Digest([seed; 32])
    }

    fn endpoint(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn invite(db: &Digest, seed: u8) -> Invite {
        Invite {
            db: db.to_hex(),
            endpoint: endpoint(seed).to_string(),
            relay: None,
            addrs: vec![format!("127.0.0.1:{}", 4000 + seed as u16)],
        }
    }

    fn table_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sameroot-known-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known");
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn a_blind_opening_is_bound_to_the_database_and_both_endpoints() {
        let (db, other_db) = (database(20), database(21));
        let (dialer, acceptor, third) = (
            *endpoint(22).as_bytes(),
            *endpoint(23).as_bytes(),
            *endpoint(24).as_bytes(),
        );
        let opening = blind_opening(&db, &dialer, &acceptor);
        assert_eq!(opening, blind_opening(&db, &dialer, &acceptor));
        assert_ne!(opening, db.0);
        assert_ne!(opening, blind_opening(&other_db, &dialer, &acceptor));
        assert_ne!(opening, blind_opening(&db, &acceptor, &dialer));
        assert_ne!(opening, blind_opening(&db, &third, &acceptor));
        assert_ne!(opening, blind_reply(&db, &acceptor, &dialer));
        assert_ne!(
            blind_reply(&db, &acceptor, &dialer),
            blind_reply(&db, &third, &dialer)
        );
    }

    #[test]
    fn local_is_a_source_of_its_own() {
        assert_eq!(Source::parse(Source::Local.as_str()), Some(Source::Local));
        assert_ne!(Source::Local.as_str(), Source::Exchange.as_str());
    }

    #[test]
    fn public_is_a_source_of_its_own() {
        assert_eq!(Source::parse("public"), Some(Source::Public));
        assert_eq!(Source::Public.as_str(), "public");
    }

    #[test]
    fn a_public_holder_never_replaces_a_known_contact() {
        let db = database(15);
        let mut table = KnownPeers::load(table_path("public"));
        let named = invite(&db, 16);
        table.add(&db, named.clone(), Source::Exchange, "");
        let mut id_only = named.clone();
        id_only.addrs.clear();
        assert!(!table.add_if_unknown(&db, id_only.clone(), Source::Public, ""));
        assert_eq!(
            table.for_db(&db),
            vec![KnownPeer {
                invite: named,
                source: Source::Exchange,
                last_session_ms: 0,
            }]
        );
        let newcomer = invite(&db, 17);
        assert!(table.add_if_unknown(&db, newcomer.clone(), Source::Public, ""));
        assert_eq!(table.for_db(&db)[1].source, Source::Public);
        let own = invite(&db, 18);
        assert!(!table.add_if_unknown(&db, own.clone(), Source::Public, &own.endpoint));
    }

    #[test]
    fn settings_default_to_exchange_and_local() {
        let (settings, unknown) = DiscoverySettings::from_env_value(None);
        assert!(settings.exchange && settings.local);
        assert!(unknown.is_empty());
    }

    #[test]
    fn an_empty_setting_means_the_default() {
        let (settings, unknown) = DiscoverySettings::from_env_value(Some(" "));
        assert!(settings.exchange && settings.local);
        assert!(unknown.is_empty());
    }

    #[test]
    fn a_named_contact_does_not_replace_one_that_worked() {
        let db = database(10);
        let mut table = KnownPeers::load(table_path("spoil"));
        let good = invite(&db, 11);
        table.add(&db, good.clone(), Source::Exchange, "");
        table.mark_session(&db, &good.endpoint, 5);
        let mut spoiled = good.clone();
        spoiled.relay = Some("x".into());
        assert!(!table.add(&db, spoiled.clone(), Source::Exchange, ""));
        assert_eq!(table.for_db(&db)[0].invite, good);
        table.update_from_session(&db, spoiled.clone());
        assert_eq!(table.for_db(&db)[0].invite, spoiled);
    }

    #[test]
    fn changed_entries_are_written_at_most_once_in_10_s() {
        let db = database(12);
        let path = table_path("rate");
        let mut table = KnownPeers::load(path.clone());
        table.add(&db, invite(&db, 13), Source::Exchange, "");
        table.save_if_due(ENTRY_SAVE_INTERVAL_MS).unwrap();
        table.add(&db, invite(&db, 14), Source::Exchange, "");
        table.save_if_due(ENTRY_SAVE_INTERVAL_MS + 1).unwrap();
        assert_eq!(KnownPeers::load(path.clone()).for_db(&db).len(), 1);
        table.save_if_due(2 * ENTRY_SAVE_INTERVAL_MS).unwrap();
        assert_eq!(KnownPeers::load(path).for_db(&db).len(), 2);
    }

    #[test]
    fn none_turns_everything_off() {
        let (settings, unknown) = DiscoverySettings::from_env_value(Some("none"));
        assert!(!settings.exchange && !settings.local);
        assert!(unknown.is_empty());
    }

    #[test]
    fn an_unknown_word_is_reported() {
        let (settings, unknown) = DiscoverySettings::from_env_value(Some("exchange,carrier"));
        assert!(settings.exchange && !settings.local);
        assert_eq!(unknown, vec!["carrier".to_owned()]);
    }

    #[test]
    fn a_contact_round_trips_into_an_invite() {
        let db = database(1);
        let addrs = vec!["192.0.2.1:7000".to_owned()];
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: contact_of(Some("https://relay.example/"), &addrs),
        };
        let invite = invite_from_offer(&db, &offer).unwrap();
        assert_eq!(invite.db, db.to_hex());
        assert_eq!(invite.endpoint, endpoint(9).to_string());
        assert_eq!(invite.relay.as_deref(), Some("https://relay.example/"));
        assert_eq!(invite.addrs, addrs);
    }

    #[test]
    fn a_contact_that_is_not_a_map_gives_no_invite() {
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: Value::Text("relay".into()),
        };
        assert!(invite_from_offer(&database(1), &offer).is_none());
        let mut bad_addrs = Map::new();
        bad_addrs.insert("addrs", Value::Array(vec![Value::Uint(1)]));
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: Value::Map(bad_addrs),
        };
        assert!(invite_from_offer(&database(1), &offer).is_none());
    }

    #[test]
    fn a_deeply_nested_contact_is_not_passed_on() {
        let db = database(1);
        let mut nested = Value::Text("deep".into());
        for _ in 0..14 {
            nested = Value::Array(vec![nested]);
        }
        let mut nested_in_addrs = Map::new();
        nested_in_addrs.insert("addrs", nested.clone());
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: Value::Map(nested_in_addrs),
        };
        assert!(offer_in_normal_form(&db, &offer).is_none());

        let mut nested_in_other_key = Map::new();
        nested_in_other_key
            .insert("relay", Value::Text("https://relay.example/".into()))
            .insert(
                "addrs",
                Value::Array(vec![Value::Text("192.0.2.1:7000".into())]),
            )
            .insert("extra", nested);
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: Value::Map(nested_in_other_key),
        };
        let passed_on = offer_in_normal_form(&db, &offer).unwrap();
        assert_eq!(passed_on.endpoint, offer.endpoint);
        assert_eq!(
            passed_on.contact,
            contact_of(
                Some("https://relay.example/"),
                &["192.0.2.1:7000".to_owned()]
            )
        );
    }

    #[test]
    fn a_contact_with_too_many_addresses_or_a_long_relay_gives_no_invite() {
        let db = database(1);
        let many: Vec<String> = (0..=MAX_CONTACT_ADDRESSES)
            .map(|i| format!("192.0.2.1:{}", 7000 + i))
            .collect();
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: contact_of(None, &many),
        };
        assert!(invite_from_offer(&db, &offer).is_none());
        let long_relay = format!("https://{}.example/", "r".repeat(MAX_CONTACT_RELAY_LENGTH));
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: contact_of(Some(&long_relay), &many[..1]),
        };
        assert!(invite_from_offer(&db, &offer).is_none());
        let offer = OfferedPeer {
            endpoint: *endpoint(9).as_bytes(),
            contact: contact_of(None, &many[..MAX_CONTACT_ADDRESSES]),
        };
        assert!(invite_from_offer(&db, &offer).is_some());
    }

    #[test]
    fn a_failed_dial_waits_longer_each_time_and_success_clears_it() {
        let start = Instant::now();
        let mut backoff = DialBackoff::default();
        assert!(!backoff.is_waiting("a", start));
        backoff.record_failure("a", start);
        assert!(backoff.is_waiting("a", start + FIRST_DIAL_BACKOFF - Duration::from_secs(1)));
        assert!(!backoff.is_waiting("a", start + FIRST_DIAL_BACKOFF));
        assert!(!backoff.is_waiting("b", start));
        backoff.record_failure("a", start);
        assert!(backoff.is_waiting("a", start + FIRST_DIAL_BACKOFF));
        assert!(!backoff.is_waiting("a", start + 2 * FIRST_DIAL_BACKOFF));
        for _ in 0..40 {
            backoff.record_failure("a", start);
        }
        assert!(backoff.is_waiting("a", start + MAX_DIAL_BACKOFF - Duration::from_secs(1)));
        assert!(!backoff.is_waiting("a", start + MAX_DIAL_BACKOFF));
        backoff.record_success("a");
        assert!(!backoff.is_waiting("a", start));
    }

    #[test]
    fn a_local_refusal_ends_after_its_lifetime() {
        let start = Instant::now();
        let (db, other_db) = (database(30), database(31));
        let mut refusals = LocalRefusals::default();
        refusals.record(endpoint(32), db, start);
        assert!(refusals.is_refused(&endpoint(32), &db, start));
        assert!(!refusals.is_refused(&endpoint(32), &other_db, start));
        assert!(!refusals.is_refused(&endpoint(32), &db, start + LOCAL_REFUSAL_LIFETIME));
        refusals.forget(&endpoint(32));
        assert!(!refusals.is_refused(&endpoint(32), &db, start));
    }

    #[test]
    fn the_own_endpoint_is_never_added() {
        let db = database(2);
        let mut table = KnownPeers::load(table_path("own"));
        let own = invite(&db, 3);
        assert!(!table.add(&db, own.clone(), Source::Exchange, &own.endpoint));
        assert!(table.for_db(&db).is_empty());
    }

    #[test]
    fn the_table_keeps_64_entries_and_drops_the_oldest_session() {
        let db = database(4);
        let mut table = KnownPeers::load(table_path("limit"));
        for seed in 1..=MAX_KNOWN_PER_DATABASE as u8 {
            let peer = invite(&db, seed);
            table.add(&db, peer.clone(), Source::Exchange, "");
            table.mark_session(&db, &peer.endpoint, 1_000 + seed as u64);
        }
        let newcomer = invite(&db, 200);
        assert!(table.add(&db, newcomer.clone(), Source::Exchange, ""));
        let peers = table.for_db(&db);
        assert_eq!(peers.len(), MAX_KNOWN_PER_DATABASE);
        assert!(
            !peers
                .iter()
                .any(|p| p.invite.endpoint == endpoint(1).to_string())
        );
        assert!(peers.iter().any(|p| p.invite.endpoint == newcomer.endpoint));
    }

    #[test]
    fn the_table_survives_a_reload_and_skips_bad_lines() {
        let db = database(5);
        let path = table_path("reload");
        let mut table = KnownPeers::load(path.clone());
        table.add(&db, invite(&db, 6), Source::Exchange, "");
        table.mark_session(&db, &endpoint(6).to_string(), 77);
        table.save_if_due(SESSION_TIME_SAVE_INTERVAL_MS).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"garbage line\n").unwrap();
        let reloaded = KnownPeers::load(path);
        assert_eq!(reloaded.for_db(&db), table.for_db(&db));
        assert_eq!(reloaded.for_db(&db)[0].last_session_ms, 77);
        assert_eq!(reloaded.count_by_source(&db), vec![(Source::Exchange, 1)]);
    }

    #[test]
    fn known_peers_move_to_a_successor() {
        let (parent, child) = (database(7), database(8));
        let mut table = KnownPeers::load(table_path("successor"));
        table.add(&parent, invite(&parent, 9), Source::Exchange, "");
        table.copy_to_successor(&parent, &child);
        let moved = table.for_db(&child);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].invite.db, child.to_hex());
        assert_eq!(moved[0].invite.endpoint, endpoint(9).to_string());
    }
}
