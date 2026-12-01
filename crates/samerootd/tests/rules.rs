//! The rules that a database creator chooses, enforced by each node on each write,
//! with writes in the shared subspace.

mod common;

use common::*;
use sameroot_core::cbor::{Map, Value};
use sameroot_core::*;
use sameroot_rpc::{Fields, request};

fn database_with_rules(owner: &SecretKey, access: Value) -> SignedGenesis {
    Genesis::new("rules", owner.public(), access, now_ms() - 60_000).sign(owner)
}

fn add_database(node: &Daemon, owner: &SecretKey, genesis: &SignedGenesis) {
    let mut m = request("db.add");
    m.insert("genesis", Value::Bytes(genesis.encode())).insert(
        "cert",
        Value::Bytes(delegate(owner, genesis.id(), node.device()).encode()),
    );
    node.call(m);
}

fn put_shared(node: &Daemon, path: &str, value: &[u8]) -> Map {
    let mut m = request("put");
    m.insert("path", Value::Text(path.into()))
        .insert("value", Value::Bytes(value.to_vec()))
        .insert("shared", Value::Bool(true));
    node.try_call(m).unwrap()
}

fn put_own(node: &Daemon, path: &str, value: &[u8]) -> Map {
    let mut m = request("put");
    m.insert("path", Value::Text(path.into()))
        .insert("value", Value::Bytes(value.to_vec()));
    node.try_call(m).unwrap()
}

fn get_shared(node: &Daemon, path: &str) -> Option<Vec<u8>> {
    let mut m = request("get");
    m.insert("path", Value::Text(path.into()))
        .insert("subspace", Value::Text("shared".into()));
    match node.call(m).get("entry") {
        Some(Value::Map(e)) => e.bytes("value").map(<[u8]>::to_vec),
        _ => None,
    }
}

fn rules_of(node: &Daemon, db: &Digest) -> String {
    node.call(request("status"))
        .list("databases")
        .unwrap()
        .iter()
        .find_map(|d| match d {
            Value::Map(m) if m.text("id") == Some(db.to_hex().as_str()) => {
                m.text("rules").map(str::to_owned)
            }
            _ => None,
        })
        .unwrap()
}

#[test]
fn each_writer_writes_only_under_its_own_name() {
    let owner = SecretKey::from_seed([0x71; 32]);
    let (mut a, mut b) = (Daemon::new(), Daemon::new());
    a.start();
    b.start();
    let genesis = database_with_rules(&owner, logic::presets::namespace_per_writer());
    let db = genesis.id();
    add_database(&a, &owner, &genesis);
    b.join(a.invite(&db));
    assert_eq!(
        rules_of(&a, &db),
        "namespace-per-writer · lww · negate author"
    );

    let a_name = format!("agents/{}/note", a.device().to_hex());
    let b_name = format!("agents/{}/note", b.device().to_hex());
    assert_eq!(put_shared(&a, &a_name, b"from A").flag("ok"), Some(true));
    let refused = put_shared(&a, &b_name, b"A under B's name");
    assert_ne!(refused.flag("ok"), Some(true), "A wrote under B's name");
    assert_ne!(put_own(&a, "notes/own", b"x").flag("ok"), Some(true));

    wait_for(
        "B holds the database",
        30,
        || {
            b.try_call(request("status"))
                .is_ok_and(|s| s.list("databases").is_some_and(|d| !d.is_empty()))
        },
        &[&a, &b],
    );
    assert_eq!(put_shared(&b, &b_name, b"from B").flag("ok"), Some(true));
    wait_for(
        "A reads B's note in the shared subspace",
        30,
        || get_shared(&a, &b_name).as_deref() == Some(b"from B".as_slice()),
        &[&a, &b],
    );
    wait_for(
        "B reads A's note in the shared subspace",
        30,
        || get_shared(&b, &a_name).as_deref() == Some(b"from A".as_slice()),
        &[&a, &b],
    );
}

#[test]
fn only_the_owner_and_its_delegates_write_in_an_owner_only_database() {
    let owner = SecretKey::from_seed([0x72; 32]);
    let (mut a, mut b) = (Daemon::new(), Daemon::new());
    a.start();
    b.start();
    let genesis = database_with_rules(&owner, logic::presets::owner_only());
    let db = genesis.id();
    add_database(&a, &owner, &genesis);
    b.join(a.invite(&db));
    assert_eq!(rules_of(&a, &db), "owner-only · lww · negate author");
    assert_eq!(put_own(&a, "notes/a", b"delegated").flag("ok"), Some(true));
    wait_for(
        "B holds the database",
        30,
        || {
            b.try_call(request("status"))
                .is_ok_and(|s| s.list("databases").is_some_and(|d| !d.is_empty()))
        },
        &[&a, &b],
    );
    assert_ne!(
        put_own(&b, "notes/b", b"not delegated").flag("ok"),
        Some(true),
        "a device without a delegation wrote"
    );
    assert_ne!(put_shared(&a, "notes/shared", b"x").flag("ok"), Some(true));
}

fn agent_key(node: &Daemon, agent: &str) -> String {
    let mut m = request("agent.key");
    m.insert("agent", Value::Text(agent.into()));
    node.call(m).text("key").unwrap().to_owned()
}

fn put_shared_as(node: &Daemon, agent: &str, path: &str, value: &[u8]) -> Map {
    let mut m = request("put");
    m.insert("path", Value::Text(path.into()))
        .insert("value", Value::Bytes(value.to_vec()))
        .insert("shared", Value::Bool(true))
        .insert("agent", Value::Text(agent.into()));
    node.try_call(m).unwrap()
}

#[test]
fn agents_write_under_their_own_keys_in_the_shared_subspace() {
    let owner = SecretKey::from_seed([0x73; 32]);
    let mut a = Daemon::new();
    a.start();
    let genesis = database_with_rules(&owner, logic::presets::namespace_per_writer());
    add_database(&a, &owner, &genesis);

    let claude = agent_key(&a, "claude");
    assert_eq!(
        agent_key(&a, "claude"),
        claude,
        "the shared key of an agent changed"
    );
    let codex = agent_key(&a, "codex");
    assert_ne!(claude, codex);
    assert_ne!(claude, a.device().to_hex());

    let own_name = format!("agents/{claude}/note");
    assert_eq!(
        put_shared_as(&a, "claude", &own_name, b"mine").flag("ok"),
        Some(true)
    );
    let other_name = format!("agents/{codex}/note");
    assert_ne!(
        put_shared_as(&a, "claude", &other_name, b"not mine").flag("ok"),
        Some(true),
        "an agent wrote under another agent's name"
    );
    assert_eq!(
        get_shared(&a, &own_name).as_deref(),
        Some(b"mine".as_slice())
    );
}
