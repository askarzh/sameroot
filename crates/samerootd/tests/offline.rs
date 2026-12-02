//! `sameroot offline`: a running node drops its peers, keeps its writes local, and
//! converges when it goes online again.

mod common;

use common::*;
use sameroot_core::cbor::{Map, Value};
use sameroot_core::*;
use sameroot_rpc::{Fields, request};

fn peer_sessions(node: &Daemon, db: &Digest) -> usize {
    node.call(request("status"))
        .list("databases")
        .unwrap_or(&[])
        .iter()
        .find_map(|d| match d {
            Value::Map(m) if m.text("id") == Some(db.to_hex().as_str()) => {
                m.list("peers").map(<[Value]>::len)
            }
            _ => None,
        })
        .unwrap_or(0)
}

fn state_of(node: &Daemon, db: &Digest) -> Option<String> {
    node.call(request("status"))
        .list("databases")?
        .iter()
        .find_map(|d| match d {
            Value::Map(m) if m.text("id") == Some(db.to_hex().as_str()) => {
                m.text("state").map(str::to_owned)
            }
            _ => None,
        })
}

fn set_offline(node: &Daemon, on: bool) -> Map {
    let mut m = request("offline");
    m.insert("on", Value::Bool(on));
    node.call(m)
}

fn blob_connection_closes_as_offline(invite: &str) -> bool {
    let invite = sameroot_rpc::Invite::parse(invite).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut addr = iroh::EndpointAddr::new(invite.endpoint.parse().unwrap());
        for direct in &invite.addrs {
            addr = addr.with_ip_addr(direct.parse().unwrap());
        }
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let connection = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            endpoint.connect(addr, iroh_blobs::ALPN),
        )
        .await
        .expect("no answer to the blob protocol")
        .unwrap();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(10), connection.closed())
            .await
            .expect("the blob connection stays open while offline");
        endpoint.close().await;
        matches!(
            closed,
            iroh::endpoint::ConnectionError::ApplicationClosed(close)
                if close.reason.as_ref() == b"offline"
        )
    })
}

#[test]
fn an_offline_node_keeps_its_writes_and_converges_when_it_comes_back() {
    let owner = SecretKey::from_seed([0x81; 32]);
    let (mut a, mut b) = (Daemon::new(), Daemon::new());
    a.start();
    b.start();
    let genesis = database(&owner, 1 << 20);
    let db = genesis.id();
    let mut m = request("db.add");
    m.insert("genesis", Value::Bytes(genesis.encode())).insert(
        "cert",
        Value::Bytes(delegate(&owner, db, a.device()).encode()),
    );
    a.call(m);
    b.join(a.invite(&db));
    wait_for(
        "B and A in session",
        60,
        || peer_sessions(&a, &db) == 1 && peer_sessions(&b, &db) == 1,
        &[&a, &b],
    );

    assert_eq!(set_offline(&b, true).flag("offline"), Some(true));
    wait_for(
        "no sessions on either side",
        20,
        || peer_sessions(&a, &db) == 0 && peer_sessions(&b, &db) == 0,
        &[&a, &b],
    );
    assert!(blob_connection_closes_as_offline(&b.invite(&db)));
    a.put("notes/from-a", b"written while B was offline");
    b.put("notes/from-b", b"written offline");
    let (writer_a, writer_b) = (owner.public(), b.device());
    std::thread::sleep(std::time::Duration::from_secs(20));
    assert_eq!(peer_sessions(&b, &db), 0, "B reconnected while offline");
    assert!(b.get(&writer_a, "notes/from-a").is_none());
    assert!(a.get(&writer_b, "notes/from-b").is_none());
    assert_ne!(state_of(&a, &db), state_of(&b, &db));

    assert_eq!(set_offline(&b, false).flag("offline"), Some(false));
    wait_for(
        "both writes on both nodes, one state",
        60,
        || {
            b.get(&writer_a, "notes/from-a").is_some()
                && a.get(&writer_b, "notes/from-b").is_some()
                && state_of(&a, &db) == state_of(&b, &db)
        },
        &[&a, &b],
    );
}
