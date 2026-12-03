//! A side that lacks the genesis waits for it only for a limited time, so that a peer
//! that never sends it cannot hold a session slot.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sameroot_core::cbor::{self, Map, Value};
use sameroot_core::*;
use sameroot_store::Store;
use sameroot_sync::{Error, Exchange, GENESIS_TIMEOUT, MemValues, Session, run_with_exchange};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

fn genesis() -> SignedGenesis {
    let owner = SecretKey::from_seed([0x47; 32]);
    Genesis::new(
        "genesis deadline",
        owner.public(),
        logic::presets::own_subspace(),
        now_ms() - 60_000,
    )
    .sign(&owner)
}

async fn send_frame(stream: &mut tokio::io::DuplexStream, value: Value) {
    let bytes = cbor::encode(&value);
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
}

fn hello_of_a_holder(db: &Digest, serves_only_a_stub: bool) -> Value {
    let mut hello = Map::new();
    hello
        .insert("t", Value::Text("hello".into()))
        .insert("v", Value::Uint(sameroot_sync::PROTOCOL_VERSION))
        .insert("nonce", Value::Bytes(vec![0; 16]))
        .insert("db", Value::Bytes(db.0.to_vec()))
        .insert("needGenesis", Value::Bool(false))
        .insert("clock", Value::Uint(now_ms()));
    if serves_only_a_stub {
        hello.insert("forwards", Value::Array(Vec::new()));
    }
    Value::Map(hello)
}

struct SessionWithoutGenesis {
    peer: tokio::io::DuplexStream,
    session: Session,
    result: tokio::task::JoinHandle<sameroot_sync::Result<()>>,
}

async fn start_without_genesis(db: Digest) -> SessionWithoutGenesis {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let (own_side, peer) = tokio::io::duplex(1 << 20);
    let (events_tx, _events_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let result = tokio::spawn(run_with_exchange(
        own_side,
        store,
        MemValues::new(),
        db,
        events_tx,
        ready_tx,
        Exchange::off(),
    ));
    SessionWithoutGenesis {
        peer,
        session: ready_rx.await.unwrap(),
        result,
    }
}

async fn assert_ends_for_want_of_the_genesis(started: SessionWithoutGenesis) {
    let begin = tokio::time::Instant::now();
    let result = tokio::time::timeout(GENESIS_TIMEOUT + Duration::from_secs(5), started.result)
        .await
        .expect("the session still waits for the genesis")
        .unwrap();
    match result {
        Err(Error::Protocol(reason)) => assert!(reason.contains("genesis"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(begin.elapsed() >= GENESIS_TIMEOUT - Duration::from_secs(1));
    assert!(!started.session.is_open());
    drop(started.peer);
}

#[tokio::test(start_paused = true)]
async fn a_session_that_lacks_the_genesis_ends_when_the_genesis_does_not_come() {
    let db = genesis().id();
    let mut started = start_without_genesis(db).await;
    send_frame(&mut started.peer, hello_of_a_holder(&db, false)).await;
    assert_ends_for_want_of_the_genesis(started).await;
}

#[tokio::test(start_paused = true)]
async fn a_stub_session_that_lacks_the_genesis_ends_when_the_genesis_does_not_come() {
    let db = genesis().id();
    let mut started = start_without_genesis(db).await;
    send_frame(&mut started.peer, hello_of_a_holder(&db, true)).await;
    assert_ends_for_want_of_the_genesis(started).await;
}

#[tokio::test(start_paused = true)]
async fn a_session_whose_genesis_came_has_no_deadline() {
    let g = genesis();
    let db = g.id();
    let mut started = start_without_genesis(db).await;
    send_frame(&mut started.peer, hello_of_a_holder(&db, false)).await;
    let mut genesis_frame = Map::new();
    genesis_frame
        .insert("t", Value::Text("genesis".into()))
        .insert("g", Value::Bytes(g.encode()));
    send_frame(&mut started.peer, Value::Map(genesis_frame)).await;
    tokio::time::sleep(GENESIS_TIMEOUT * 3).await;
    assert!(started.session.is_open());
    assert!(!started.result.is_finished());
    drop(started.peer);
}
