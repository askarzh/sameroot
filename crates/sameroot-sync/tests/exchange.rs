//! The exchange of peers between sessions (design 0005 §5).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sameroot_core::cbor::{self, Value};
use sameroot_core::*;
use sameroot_store::Store;
use sameroot_sync::{
    Error, Event, Exchange, MAX_CONTACT_BYTES, MAX_OFFERED_PEERS, MemValues, OfferedPeer, Session,
    run_with_exchange,
};
use tokio::sync::{mpsc, oneshot};

struct World {
    owner: SecretKey,
    genesis: SignedGenesis,
}

fn world() -> World {
    let owner = SecretKey::from_seed([0x43; 32]);
    let genesis = Genesis::new(
        "exchange",
        owner.public(),
        logic::presets::own_subspace(),
        now_ms() - 60_000,
    )
    .sign(&owner);
    World { owner, genesis }
}

#[derive(Clone)]
struct Replica {
    store: Arc<Mutex<Store>>,
    values: MemValues,
}

fn replica(w: &World) -> Replica {
    let store = Store::in_memory().unwrap();
    store.add_database(&w.genesis).unwrap();
    Replica {
        store: Arc::new(Mutex::new(store)),
        values: MemValues::new(),
    }
}

fn put(w: &World, key: &str, value: &[u8]) -> SignedEntry {
    Header {
        db: w.genesis.id(),
        subspace: Subspace::Owner(w.owner.public()),
        path: Path::parse(key).unwrap(),
        op: Op::Put,
        ts: now_ms() - 10,
        exp: None,
        value_size: value.len() as u64,
        value_hash: value_hash(value),
        target: None,
        signer: w.owner.public(),
        cert: None,
        work: 0,
    }
    .sign(&w.owner)
}

fn accepting(contact: &str) -> Exchange {
    Exchange {
        accepts_peers: true,
        contact: Some(Value::Text(contact.into())),
        announces_publicly: false,
    }
}

struct Side {
    session: Session,
    events: mpsc::UnboundedReceiver<Event>,
}

async fn connect_pair(
    a: &Replica,
    b: &Replica,
    db: Digest,
    exchange_a: Exchange,
    exchange_b: Exchange,
) -> (Side, Side) {
    let (x, y) = tokio::io::duplex(1 << 20);
    let mut sides = Vec::new();
    for (stream, replica, exchange) in [(x, a.clone(), exchange_a), (y, b.clone(), exchange_b)] {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = run_with_exchange(
                stream,
                replica.store,
                replica.values,
                db,
                events_tx,
                ready_tx,
                exchange,
            )
            .await;
        });
        sides.push(Side {
            session: ready_rx.await.unwrap(),
            events: events_rx,
        });
    }
    let b_side = sides.pop().unwrap();
    (sides.pop().unwrap(), b_side)
}

async fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn offered_peers_in(events: &mut mpsc::UnboundedReceiver<Event>) -> Vec<Vec<OfferedPeer>> {
    let mut lists = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::PeersOffered { peers, .. } = event {
            lists.push(peers);
        }
    }
    lists
}

fn peer_c() -> OfferedPeer {
    OfferedPeer {
        endpoint: [7; 32],
        contact: Value::Text("c".into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_contact_is_seen_after_hello() {
    let w = world();
    let (a, b) = (replica(&w), replica(&w));
    let (side_a, side_b) =
        connect_pair(&a, &b, w.genesis.id(), accepting("a"), accepting("b")).await;
    wait_until("both contacts", 5, || {
        side_a.session.peer_contact() == Some(Value::Text("b".into()))
            && side_b.session.peer_contact() == Some(Value::Text("a".into()))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_peer_that_says_pub_counts_as_announcing_publicly() {
    let w = world();
    let (a, b) = (replica(&w), replica(&w));
    let announcing = Exchange {
        announces_publicly: true,
        ..accepting("a")
    };
    let (side_a, side_b) = connect_pair(&a, &b, w.genesis.id(), announcing, accepting("b")).await;
    wait_until("the contact of A at B", 5, || {
        side_b.session.peer_contact() == Some(Value::Text("a".into()))
    })
    .await;
    assert!(side_b.session.peer_announces_publicly());
    wait_until("the contact of B at A", 5, || {
        side_a.session.peer_contact() == Some(Value::Text("b".into()))
    })
    .await;
    assert!(!side_a.session.peer_announces_publicly());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offered_peers_reach_a_peer_that_accepts_them() {
    let w = world();
    let (a, b) = (replica(&w), replica(&w));
    let (side_a, mut side_b) =
        connect_pair(&a, &b, w.genesis.id(), accepting("a"), accepting("b")).await;
    assert!(side_a.session.offer_peers(vec![peer_c()]));
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while received.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no peers arrived");
        tokio::time::sleep(Duration::from_millis(100)).await;
        received = offered_peers_in(&mut side_b.events);
    }
    assert_eq!(received, vec![vec![peer_c()]]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_px_gets_no_peers_and_keeps_its_session() {
    let w = world();
    let db = w.genesis.id();
    let (a, b) = (replica(&w), replica(&w));
    let (side_a, mut side_b) = connect_pair(&a, &b, db, accepting("a"), Exchange::off()).await;
    side_a.session.offer_peers(vec![peer_c()]);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(side_a.session.is_open() && side_b.session.is_open());
    assert!(offered_peers_in(&mut side_b.events).is_empty());
    assert_eq!(side_b.session.peer_contact(), Some(Value::Text("a".into())));
    assert_eq!(side_a.session.peer_contact(), None);

    let entry = put(&w, "notes/after", b"v");
    a.values.insert(b"v");
    a.store
        .lock()
        .unwrap()
        .insert_entry(&entry, &[], now_ms())
        .unwrap();
    side_a.session.push(vec![entry.id()]);
    wait_until("pushed record", 5, || {
        b.store
            .lock()
            .unwrap()
            .record(&db, &entry.id())
            .unwrap()
            .is_some()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unchanged_list_is_sent_once() {
    let w = world();
    let (a, b) = (replica(&w), replica(&w));
    let (side_a, mut side_b) =
        connect_pair(&a, &b, w.genesis.id(), accepting("a"), accepting("b")).await;
    for _ in 0..3 {
        side_a.session.offer_peers(vec![peer_c()]);
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(offered_peers_in(&mut side_b.events).len(), 1);
}

struct RawPeer {
    stream: tokio::io::DuplexStream,
}

impl RawPeer {
    async fn send(&mut self, value: Value) {
        use tokio::io::AsyncWriteExt;
        let bytes = cbor::encode(&value);
        self.stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }
}

struct RawSession {
    peer: RawPeer,
    session: Session,
    events: mpsc::UnboundedReceiver<Event>,
    result: oneshot::Receiver<sameroot_sync::Result<()>>,
}

async fn raw_session(r: &Replica, db: Digest, me: Option<Value>) -> RawSession {
    let (x, y) = tokio::io::duplex(1 << 20);
    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (result_tx, result_rx) = oneshot::channel();
    let (store, values) = (r.store.clone(), r.values.clone());
    tokio::spawn(async move {
        let result = run_with_exchange(
            x,
            store,
            values,
            db,
            events_tx,
            ready_tx,
            accepting("local"),
        )
        .await;
        let _ = result_tx.send(result);
    });
    let mut peer = RawPeer { stream: y };
    let mut hello = cbor::Map::new();
    hello
        .insert("t", Value::Text("hello".into()))
        .insert("v", Value::Uint(sameroot_sync::PROTOCOL_VERSION))
        .insert("nonce", Value::Bytes(vec![0; 16]))
        .insert("db", Value::Bytes(db.0.to_vec()))
        .insert("needGenesis", Value::Bool(false))
        .insert("clock", Value::Uint(now_ms()))
        .insert("px", Value::Bool(true));
    if let Some(me) = me {
        hello.insert("me", me);
    }
    peer.send(Value::Map(hello)).await;
    RawSession {
        peer,
        session: ready_rx.await.unwrap(),
        events: events_rx,
        result: result_rx,
    }
}

fn peers_frame(items: Vec<Value>) -> Value {
    let mut m = cbor::Map::new();
    m.insert("t", Value::Text("peers".into()))
        .insert("list", Value::Array(items));
    Value::Map(m)
}

fn peer_item(id: Vec<u8>, contact: &str) -> Value {
    let mut m = cbor::Map::new();
    m.insert("id", Value::Bytes(id))
        .insert("me", Value::Text(contact.into()));
    Value::Map(m)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_above_the_limit_ends_the_session() {
    let w = world();
    let r = replica(&w);
    let mut raw = raw_session(&r, w.genesis.id(), None).await;
    let items = (0..=MAX_OFFERED_PEERS)
        .map(|i| peer_item(vec![i as u8; 32], "x"))
        .collect();
    raw.peer.send(peers_frame(items)).await;
    let result = tokio::time::timeout(Duration::from_secs(5), raw.result)
        .await
        .expect("the session did not end")
        .unwrap();
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_or_malformed_contact_is_no_contact() {
    let w = world();
    let r = replica(&w);
    let large = Value::Text("x".repeat(MAX_CONTACT_BYTES + 1));
    let mut raw = raw_session(&r, w.genesis.id(), Some(large)).await;
    raw.peer
        .send(peers_frame(vec![
            peer_item(vec![1; 31], "short id"),
            peer_item(vec![2; 32], "good"),
        ]))
        .await;
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while received.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no peers arrived");
        tokio::time::sleep(Duration::from_millis(50)).await;
        received = offered_peers_in(&mut raw.events);
    }
    assert_eq!(
        received,
        vec![vec![OfferedPeer {
            endpoint: [2; 32],
            contact: Value::Text("good".into()),
        }]]
    );
    assert_eq!(raw.session.peer_contact(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_that_come_too_often_end_the_session() {
    let w = world();
    let r = replica(&w);
    let mut raw = raw_session(&r, w.genesis.id(), None).await;
    raw.peer
        .send(peers_frame(vec![peer_item(vec![3; 32], "first")]))
        .await;
    raw.peer
        .send(peers_frame(vec![peer_item(vec![4; 32], "second")]))
        .await;
    let result = tokio::time::timeout(Duration::from_secs(5), raw.result)
        .await
        .expect("the session did not end")
        .unwrap();
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_never_says_hello_is_dropped_in_time() {
    let w = world();
    let r = replica(&w);
    let (x, silent_peer) = tokio::io::duplex(1 << 20);
    let (events_tx, _events_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let started = tokio::time::Instant::now();
    let session_task = tokio::spawn(run_with_exchange(
        x,
        r.store.clone(),
        r.values.clone(),
        w.genesis.id(),
        events_tx,
        ready_tx,
        accepting("local"),
    ));
    let session = ready_rx.await.unwrap();
    for _ in 0..1000 {
        session.offer_peers(vec![peer_c()]);
    }
    let result = tokio::time::timeout(
        sameroot_sync::HELLO_TIMEOUT + Duration::from_secs(5),
        session_task,
    )
    .await
    .expect("the session still waits for hello")
    .unwrap();
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
    assert!(started.elapsed() >= sameroot_sync::HELLO_TIMEOUT);
    assert!(!session.is_open());
    drop(silent_peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_beyond_the_sent_part_of_a_list_sends_nothing() {
    let w = world();
    let (a, b) = (replica(&w), replica(&w));
    let (side_a, mut side_b) =
        connect_pair(&a, &b, w.genesis.id(), accepting("a"), accepting("b")).await;
    let list_with_tail = |tail: &str| -> Vec<OfferedPeer> {
        (0..MAX_OFFERED_PEERS + 8)
            .map(|i| OfferedPeer {
                endpoint: [i as u8; 32],
                contact: Value::Text(if i < MAX_OFFERED_PEERS {
                    "head".into()
                } else {
                    tail.into()
                }),
            })
            .collect()
    };
    side_a.session.offer_peers(list_with_tail("first"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    side_a.session.offer_peers(list_with_tail("second"));
    tokio::time::sleep(sameroot_sync::PEERS_INTERVAL + Duration::from_secs(3)).await;
    let received = offered_peers_in(&mut side_b.events);
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(received[0].len(), MAX_OFFERED_PEERS);
}
