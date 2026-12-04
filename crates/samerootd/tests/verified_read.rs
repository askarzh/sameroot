//! End-to-end test of a verified read: an agent's write on one node, checked on
//! another node's proof against the root of the first, in this test process.

mod common;

use common::*;
use sameroot_core::cbor::{Map, Value};
use sameroot_core::*;
use sameroot_rpc::{Fields, request};

fn ledger_root(node: &Daemon) -> Digest {
    let status = node.call(request("status"));
    match status.list("databases").unwrap_or(&[]).first() {
        Some(Value::Map(database)) => Digest::from_hex(database.text("state").unwrap()).unwrap(),
        _ => panic!("no database"),
    }
}

fn prove(node: &Daemon, subspace: &PublicKey, path: &str) -> Map {
    let mut m = request("prove");
    m.insert("path", Value::Text(path.into()))
        .insert("subspace", Value::Text(subspace.to_hex()));
    node.call(m)
}

#[test]
fn a_read_on_one_node_verifies_against_the_root_of_another() {
    let owner = SecretKey::from_seed([0x61; 32]);
    let (mut a, mut b) = (Daemon::new(), Daemon::new());
    a.start();
    b.start();
    let genesis = database(&owner, 1 << 20);
    let db = genesis.id();
    let mut add = request("db.add");
    add.insert("genesis", Value::Bytes(genesis.encode()))
        .insert(
            "cert",
            Value::Bytes(delegate(&owner, db, a.device()).encode()),
        );
    a.call(add);
    let root_before = ledger_root(&a);
    let written = a.put_as("agent-a", "demo/greeting", b"hello from A");
    assert_eq!(
        written.flag("ok"),
        Some(true),
        "{:?}",
        written.text("error")
    );

    b.join(a.invite(&db));
    let me = owner.public();
    wait_for(
        "the greeting on B",
        60,
        || b.get(&me, "demo/greeting").is_some(),
        &[&a, &b],
    );
    wait_for(
        "one root on A and B",
        60,
        || ledger_root(&a) == ledger_root(&b),
        &[&a, &b],
    );
    let root_of_a = ledger_root(&a);

    let answer = prove(&b, &me, "demo/greeting");
    let proof_bytes = answer.bytes("proof").expect("a proof");
    let read_proof = ReadProof::decode(proof_bytes).unwrap();
    let asked = AskedKey {
        database: Some(db),
        subspace: Some(Subspace::Owner(me)),
        path: Path::parse("demo/greeting").unwrap(),
    };
    let verdict = verify_read(&read_proof, &root_of_a, &asked).unwrap();
    assert!(verdict.verified(), "{:?}", verdict.failures);
    assert!(verdict.delegated_by_owner());
    assert_eq!(verdict.owner, Some(me));
    assert_eq!(verdict.database, Some(db));
    assert_eq!(verdict.certificates.len(), 2, "agent and device");
    assert_eq!(verdict.value.as_deref(), Some(&b"hello from A"[..]));
    assert_eq!(read_proof.root, root_of_a);

    let verdict = verify_read(&read_proof, &root_before, &asked).unwrap();
    assert!(!verdict.checks.inclusion);
    assert!(!verdict.verified());

    let missing = prove(&b, &me, "demo/none");
    assert_eq!(missing.get("entry"), Some(&Value::Null));
    assert!(missing.get("proof").is_none());
}
