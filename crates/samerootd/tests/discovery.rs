//! Discovery of the nodes that hold a database, step 1: the exchange of peers
//! (design 0005 §5). Real nodes on this machine, no relays.

mod common;

use common::*;
use sameroot_core::cbor::{Map, Value};
use sameroot_core::*;
use sameroot_rpc::{Fields, request};

fn db_status(node: &Daemon, db: &Digest) -> Option<Map> {
    let status = node.try_call(request("status")).ok()?;
    status.list("databases")?.iter().find_map(|d| match d {
        Value::Map(m) if m.text("id") == Some(db.to_hex().as_str()) => Some(m.clone()),
        _ => None,
    })
}

fn peer_sessions(node: &Daemon, db: &Digest) -> usize {
    db_status(node, db)
        .and_then(|d| d.list("peers").map(<[Value]>::len))
        .unwrap_or(0)
}

fn known_from(node: &Daemon, db: &Digest, source: &str) -> u64 {
    db_status(node, db)
        .and_then(|d| match d.get("known") {
            Some(Value::Map(known)) => known.uint(source),
            _ => None,
        })
        .unwrap_or(0)
}

fn endpoint_of(node: &Daemon) -> String {
    node.call(request("status"))
        .text("endpoint")
        .unwrap()
        .to_owned()
}

fn known_endpoints(node: &Daemon, db: &Digest) -> Vec<String> {
    let mut m = request("peers");
    m.insert("db", Value::Text(db.to_hex()));
    node.call(m)
        .list("peers")
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| match p {
            Value::Map(p) => p.text("endpoint").map(str::to_owned),
            _ => None,
        })
        .collect()
}

fn create_database(node: &Daemon, owner: &SecretKey) -> Digest {
    let genesis = database(owner, 1 << 20);
    let db = genesis.id();
    let mut m = request("db.add");
    m.insert("genesis", Value::Bytes(genesis.encode())).insert(
        "cert",
        Value::Bytes(delegate(owner, db, node.device()).encode()),
    );
    node.call(m);
    db
}

#[test]
fn three_nodes_form_a_mesh_and_survive_the_first() {
    let owner = SecretKey::from_seed([0x61; 32]);
    let (mut a, mut b, mut c) = (Daemon::new(), Daemon::new(), Daemon::new());
    a.start();
    b.start();
    c.start();
    let db = create_database(&a, &owner);
    b.join(a.invite(&db));
    c.join(a.invite(&db));

    wait_for(
        "B and C find each other through A",
        90,
        || peer_sessions(&c, &db) == 2 && peer_sessions(&b, &db) == 2,
        &[&a, &b, &c],
    );
    let b_endpoint = endpoint_of(&b);
    wait_for(
        "C learns of B from A",
        30,
        || known_endpoints(&c, &db).contains(&b_endpoint),
        &[&a, &b, &c],
    );
    let learned_by_exchange = known_from(&c, &db, "exchange");
    assert!(
        (1..=2).contains(&learned_by_exchange),
        "A names B, and B may name A: {learned_by_exchange}"
    );
    assert_eq!(known_from(&c, &db, "invite"), 1);

    a.stop();
    b.put("notes/after", b"written while A is down");
    let writer = b.device();
    wait_for(
        "C receives B's write without A",
        30,
        || c.get(&writer, "notes/after").is_some(),
        &[&b, &c],
    );

    c.stop();
    c.start();
    wait_for(
        "C finds B again after a restart while A is down",
        60,
        || peer_sessions(&c, &db) >= 1,
        &[&b, &c],
    );
}

#[test]
fn a_node_with_the_exchange_off_is_not_named() {
    let owner = SecretKey::from_seed([0x62; 32]);
    let (mut a, mut b, mut d) = (Daemon::new(), Daemon::new(), Daemon::new());
    d.env
        .push(("SAMEROOT_DISCOVERY".to_owned(), "none".to_owned()));
    a.start();
    b.start();
    d.start();
    let db = create_database(&a, &owner);
    d.join(a.invite(&db));
    b.join(a.invite(&db));

    wait_for(
        "A has sessions with B and D",
        60,
        || peer_sessions(&a, &db) == 2,
        &[&a, &b, &d],
    );
    std::thread::sleep(std::time::Duration::from_secs(25));
    let d_endpoint = endpoint_of(&d);
    assert!(
        !known_endpoints(&b, &db).contains(&d_endpoint),
        "B learned of D, which turned the exchange off"
    );
    assert_eq!(known_from(&d, &db, "exchange"), 0);
    assert_eq!(peer_sessions(&d, &db), 1);
}

fn add_database(node: &Daemon, owner: &SecretKey, genesis: &SignedGenesis) {
    let mut m = request("db.add");
    m.insert("genesis", Value::Bytes(genesis.encode())).insert(
        "cert",
        Value::Bytes(delegate(owner, genesis.id(), node.device()).encode()),
    );
    node.call(m);
}

fn local_only() -> (String, String) {
    ("SAMEROOT_DISCOVERY".to_owned(), "local".to_owned())
}

#[test]
fn holders_in_one_network_find_each_other_and_a_stranger_learns_nothing() {
    let owner = SecretKey::from_seed([0x63; 32]);
    let (mut a, mut b, mut stranger) = (Daemon::new(), Daemon::new(), Daemon::new());
    for node in [&mut a, &mut b, &mut stranger] {
        node.env.push(local_only());
        node.start();
    }
    let shared = database(&owner, 1 << 20);
    let db = shared.id();
    add_database(&a, &owner, &shared);
    add_database(&b, &owner, &shared);
    let other_owner = SecretKey::from_seed([0x64; 32]);
    add_database(&stranger, &other_owner, &database(&other_owner, 1 << 20));

    a.put("notes/local", b"found through mDNS");
    let writer = owner.public();
    wait_for(
        "B receives A's write with no invite",
        90,
        || b.get(&writer, "notes/local").is_some(),
        &[&a, &b, &stranger],
    );
    wait_for(
        "A and B keep each other as local peers",
        30,
        || known_from(&a, &db, "local") + known_from(&b, &db, "local") >= 1,
        &[&a, &b],
    );
    wait_for(
        "the stranger gets an opening",
        30,
        || stranger.log().contains("matches no database here"),
        &[&a, &b, &stranger],
    );
    assert!(db_status(&stranger, &db).is_none());
    assert!(
        !stranger.log().contains(&db.to_hex()[..12]),
        "the stranger saw the database id"
    );
}

#[test]
fn a_database_added_after_discovery_is_still_tried() {
    let owner = SecretKey::from_seed([0x65; 32]);
    let (mut a, mut b) = (Daemon::new(), Daemon::new());
    for node in [&mut a, &mut b] {
        node.env.push(local_only());
        node.start();
    }
    std::thread::sleep(std::time::Duration::from_secs(5));
    let shared = database(&owner, 1 << 20);
    add_database(&a, &owner, &shared);
    add_database(&b, &owner, &shared);
    a.put("notes/later", b"a database that came after mDNS");
    let writer = owner.public();
    wait_for(
        "B receives A's write in a database added after discovery",
        90,
        || b.get(&writer, "notes/later").is_some(),
        &[&a, &b],
    );
}
