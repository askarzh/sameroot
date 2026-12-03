//! Discovery of the nodes that hold a database, step 3: public discovery through the
//! Mainline DHT (design 0005 §7). Real nodes on this machine, no relays, and a local
//! test network of the DHT (`mainline::Testnet`): the tests never touch the public
//! DHT.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use common::*;
use mainline::async_dht::AsyncDht;
use mainline::{Dht, SigningKey, Testnet};
use sameroot_core::cbor::{Map, Value};
use sameroot_core::*;
use sameroot_rpc::{Fields, request};

const WINDOW_SECS: u64 = 10;

struct LocalDht {
    testnet: Testnet,
    reader: AsyncDht,
    runtime: tokio::runtime::Runtime,
}

impl LocalDht {
    fn start() -> LocalDht {
        let testnet = Testnet::builder(10)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let reader = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap()
            .as_async();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        LocalDht {
            testnet,
            reader,
            runtime,
        }
    }

    fn node(&self) -> Daemon {
        let mut node = Daemon::new();
        node.env.push((
            "SAMEROOT_DHT_BOOTSTRAP".to_owned(),
            self.testnet.bootstrap.join(","),
        ));
        node.env.push((
            "SAMEROOT_DHT_WINDOW_SECS".to_owned(),
            WINDOW_SECS.to_string(),
        ));
        node
    }

    /// The value of the item of `db` in `window`, as the DHT keeps it.
    fn item_value(&self, db: &Digest, window: u64) -> Option<Vec<u8>> {
        let mut input = db.0.to_vec();
        input.extend_from_slice(&window.to_be_bytes());
        let key = SigningKey::from_bytes(&blake3::derive_key("sameroot 1 discovery key", &input));
        let public_key = key.verifying_key().to_bytes();
        let found = self.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(20),
                self.reader.get_mutable_most_recent(&public_key, None),
            )
            .await
            .expect("a read of the local DHT in time")
        });
        found.map(|item| item.value().to_vec())
    }

    /// The values of the items of `db` in the windows around now.
    fn items_around_now(&self, db: &Digest) -> Vec<Vec<u8>> {
        let window = now_ms() / 1000 / WINDOW_SECS;
        [window - 1, window, window + 1]
            .into_iter()
            .filter_map(|w| self.item_value(db, w))
            .collect()
    }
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

fn set_public_discovery(node: &Daemon, db: &Digest, on: bool) {
    let mut m = request("discover");
    m.insert("db", Value::Text(db.to_hex()))
        .insert("public", Value::Bool(on));
    assert_eq!(node.call(m).flag("public"), Some(on));
}

fn set_offline(node: &Daemon, on: bool) {
    let mut m = request("offline");
    m.insert("on", Value::Bool(on));
    assert_eq!(node.call(m).flag("offline"), Some(on));
}

fn short_invite(node: &Daemon, db: &Digest) -> String {
    let mut m = request("invite");
    m.insert("db", Value::Text(db.to_hex()))
        .insert("public", Value::Bool(true));
    node.call(m).text("invite").unwrap().to_owned()
}

fn db_status(node: &Daemon, db: &Digest) -> Option<Map> {
    let status = node.try_call(request("status")).ok()?;
    status.list("databases")?.iter().find_map(|d| match d {
        Value::Map(m) if m.text("id") == Some(db.to_hex().as_str()) => Some(m.clone()),
        _ => None,
    })
}

fn pending_joins(node: &Daemon) -> Vec<String> {
    node.call(request("status"))
        .list("pendingJoins")
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| match p {
            Value::Map(p) => p.text("db").map(str::to_owned),
            _ => None,
        })
        .collect()
}

#[test]
fn a_node_joins_with_the_database_id_only_and_receives_a_record() {
    let dht = LocalDht::start();
    let owner = SecretKey::from_seed([0x71; 32]);
    let (mut a, mut b) = (dht.node(), dht.node());
    a.start();
    b.start();
    let db = create_database(&a, &owner);
    a.put("notes/first", b"written before B knew A");
    set_public_discovery(&a, &db, true);
    assert_eq!(
        db_status(&a, &db).unwrap().flag("public"),
        Some(true),
        "status shows the setting"
    );
    wait_for(
        "A announces the database in the local DHT",
        45,
        || !dht.items_around_now(&db).is_empty(),
        &[&a],
    );

    let invite = short_invite(&a, &db);
    assert_eq!(invite, format!("sameroot:join?v=1&db={}", db.to_hex()));
    b.join(invite);
    assert!(
        pending_joins(&b).contains(&db.to_hex()) || db_status(&b, &db).is_some(),
        "the join waits as a pending join until the genesis comes"
    );
    wait_for(
        "B finds A through the DHT and receives its record",
        60,
        || {
            b.get(&owner.public(), "notes/first").as_deref()
                == Some(&b"written before B knew A"[..])
        },
        &[&a, &b],
    );
    assert!(
        b.log().contains("(blind opening)"),
        "B reached A only with the blind opening"
    );
    let b_status = db_status(&b, &db).unwrap();
    assert_eq!(
        b_status.flag("public"),
        Some(false),
        "public stays off after a join"
    );
    match b_status.get("known") {
        Some(Value::Map(known)) => assert_eq!(known.uint("public"), Some(1)),
        other => panic!("no known peers: {other:?}"),
    }
    wait_for(
        "the pending join ends",
        10,
        || pending_joins(&b).is_empty(),
        &[&b],
    );

    a.put("notes/second", b"after the join");
    wait_for(
        "B receives a later record",
        30,
        || b.get(&owner.public(), "notes/second").is_some(),
        &[&a, &b],
    );
}

#[test]
fn a_node_with_public_discovery_off_or_offline_writes_nothing_to_the_dht() {
    let dht = LocalDht::start();
    let owner = SecretKey::from_seed([0x72; 32]);
    let mut a = dht.node();
    a.start();
    let db = create_database(&a, &owner);
    a.put("notes/private", b"not announced");
    std::thread::sleep(Duration::from_secs(WINDOW_SECS + 2));
    assert!(
        dht.items_around_now(&db).is_empty(),
        "a node with public discovery off wrote an item"
    );
    assert_eq!(db_status(&a, &db).unwrap().flag("public"), Some(false));

    set_offline(&a, true);
    set_public_discovery(&a, &db, true);
    std::thread::sleep(Duration::from_secs(WINDOW_SECS + 2));
    assert!(
        dht.items_around_now(&db).is_empty(),
        "an offline node wrote an item"
    );

    set_offline(&a, false);
    wait_for(
        "the same node announces once it is online with public discovery on",
        45,
        || !dht.items_around_now(&db).is_empty(),
        &[&a],
    );
    let endpoint = iroh_endpoint_bytes(&a);
    for value in dht.items_around_now(&db) {
        assert!(value.len() <= 1000);
        assert!(
            !value.windows(32).any(|w| w == db.0 || w == endpoint),
            "the item shows the database id or the endpoint id in the clear"
        );
    }
}

fn iroh_endpoint_bytes(node: &Daemon) -> [u8; 32] {
    let endpoint: iroh::EndpointId = node
        .call(request("status"))
        .text("endpoint")
        .unwrap()
        .parse()
        .unwrap();
    *endpoint.as_bytes()
}
