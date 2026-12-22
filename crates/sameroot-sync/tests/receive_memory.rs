//! What peers send must not grow this node's memory without limit. The tests read the
//! peak memory of the process, so they live in a binary of their own and run in turn.
#![cfg(target_os = "linux")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sameroot_core::cbor::{self, Map, Value};
use sameroot_core::*;
use sameroot_store::Store;
use sameroot_sync::{MAX_FRAME, MemValues, PROTOCOL_VERSION, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const MIB: usize = 1 << 20;

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn memory_line(name: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(name)).unwrap();
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib * 1024
}

/// Samples the memory in use until it is dropped; returns the growth on `finish`.
struct Growth {
    before: usize,
    peak: Arc<Mutex<usize>>,
    sampler: JoinHandle<()>,
}

impl Growth {
    fn start() -> Growth {
        let peak = Arc::new(Mutex::new(0));
        let seen = peak.clone();
        let sampler = tokio::spawn(async move {
            loop {
                let now = memory_line("VmRSS:");
                {
                    let mut peak = seen.lock().unwrap();
                    *peak = now.max(*peak);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        Growth {
            before: memory_line("VmRSS:"),
            peak,
            sampler,
        }
    }

    fn finish(self) -> usize {
        self.sampler.abort();
        self.peak.lock().unwrap().saturating_sub(self.before)
    }
}

struct Node {
    store: Arc<Mutex<Store>>,
    db: Digest,
}

fn node() -> Node {
    let owner = SecretKey::from_seed([0x42; 32]);
    let genesis = Genesis::new(
        "receive memory",
        owner.public(),
        logic::presets::own_subspace(),
        now_ms() - 60_000,
    )
    .sign(&owner);
    let store = Store::in_memory().unwrap();
    store.add_database(&genesis).unwrap();
    Node {
        store: Arc::new(Mutex::new(store)),
        db: genesis.id(),
    }
}

async fn send_frame(stream: &mut DuplexStream, bytes: &[u8]) -> std::io::Result<()> {
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(bytes).await
}

/// Opens a session and says hello; the task ends with the session's result.
async fn connect(node: &Node) -> (DuplexStream, JoinHandle<sameroot_sync::Result<()>>) {
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let (events, _) = mpsc::unbounded_channel();
    let (ready, _) = oneshot::channel();
    let session = tokio::spawn(run(
        near,
        node.store.clone(),
        MemValues::new(),
        node.db,
        events,
        ready,
    ));
    let mut hello = Map::new();
    hello
        .insert("t", Value::Text("hello".into()))
        .insert("v", Value::Uint(PROTOCOL_VERSION))
        .insert("nonce", Value::Bytes(vec![0; 16]))
        .insert("db", Value::Bytes(node.db.0.to_vec()))
        .insert("needGenesis", Value::Bool(false))
        .insert("clock", Value::Uint(now_ms()));
    send_frame(&mut far, &cbor::encode(&Value::Map(hello)))
        .await
        .unwrap();
    (far, session)
}

/// Canonical bytes of an array of about `size` bytes that holds `[0]` again and again.
fn dense_array(size: usize) -> Vec<u8> {
    let items = size / 2;
    let mut bytes = vec![0x9a];
    bytes.extend_from_slice(&(items as u32).to_be_bytes());
    for _ in 0..items {
        bytes.extend_from_slice(&[0x81, 0x00]);
    }
    bytes
}

fn bytes_header(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a];
    bytes.extend_from_slice(&(len as u32).to_be_bytes());
    bytes
}

async fn growth_and_error_of(frame: Vec<u8>) -> (usize, String) {
    let node = node();
    let (mut far, session) = connect(&node).await;
    let growth = Growth::start();
    let _ = send_frame(&mut far, &frame).await;
    let result = tokio::time::timeout(Duration::from_secs(60), session)
        .await
        .expect("the session ends")
        .unwrap();
    (growth.finish(), result.unwrap_err().to_string())
}

/// A frame of tiny nested arrays needs about 50 times its size once decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dense_frame_is_refused_before_it_is_decoded() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let (grown, error) = growth_and_error_of(dense_array(MAX_FRAME - 16)).await;
    assert!(grown < 100 * MIB, "{} MiB", grown / MIB);
    assert!(error.contains("too much memory"), "{error}");
}

/// The same bytes inside a record: a plain byte string to the frame's decoder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dense_record_inside_a_frame_is_refused_before_it_is_decoded() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dense = dense_array(MAX_FRAME - 1024);
    let mut frame = b"\xa2\x61t\x67records\x67records\x81\xa3\x61c\x80\x61k\x00\x61r".to_vec();
    frame.extend(bytes_header(dense.len()));
    frame.extend(dense);
    let (grown, error) = growth_and_error_of(frame).await;
    assert!(grown < 150 * MIB, "{} MiB", grown / MIB);
    assert!(error.contains("too much memory"), "{error}");
}

/// A peer that opens a session, announces the largest frame and sends `body` of it.
async fn stall(node: &Node, body: Arc<Vec<u8>>) -> JoinHandle<()> {
    let (mut far, _session) = connect(node).await;
    tokio::spawn(async move {
        let _ = far.write_all(&(MAX_FRAME as u32).to_be_bytes()).await;
        let _ = far.write_all(&body).await;
        std::future::pending::<()>().await;
    })
}

/// Sends a `getRoot` of `size` bytes and waits for its answer.
async fn is_served(node: &Node, size: usize) {
    let (mut far, _session) = connect(node).await;
    let mut ask = Map::new();
    ask.insert("t", Value::Text("getRoot".into()))
        .insert("padding", Value::Bytes(vec![0; size]));
    let bytes = cbor::encode(&Value::Map(ask));
    let exchange = async {
        send_frame(&mut far, &bytes).await.unwrap();
        let mut roots = 0;
        while roots < 2 {
            let mut len = [0u8; 4];
            far.read_exact(&mut len).await.unwrap();
            let mut bytes = vec![0u8; u32::from_be_bytes(len) as usize];
            far.read_exact(&mut bytes).await.unwrap();
            let Value::Map(answer) = cbor::decode(&bytes).unwrap() else {
                panic!("frame is not a map")
            };
            if answer.get("t") == Some(&Value::Text("root".into())) {
                roots += 1;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .unwrap_or_else(|_| panic!("a frame of {size} bytes gets no answer"));
}

/// Peers that start large frames and never finish them neither fill the memory nor
/// stop the small and large frames of others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_frames_do_not_stop_other_peers() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let node = node();
    for sent in [0, MAX_FRAME - MIB] {
        let body = Arc::new(vec![0u8; sent]);
        let growth = Growth::start();
        let mut stalled = Vec::new();
        for _ in 0..50 {
            stalled.push(stall(&node, body.clone()).await);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        is_served(&node, 10).await;
        is_served(&node, 8 * MIB).await;
        is_served(&node, 15 * MIB).await;
        let grown = growth.finish();
        for task in stalled {
            task.abort();
        }
        assert!(grown < 256 * MIB, "{} MiB", grown / MIB);
    }
}
