//! Known-answer vectors for sealed values and hidden names (`vectors/seal.json` and
//! `vectors/seal-v2.json`).
//!
//! Memory written today must stay readable: a change to a context string, to the
//! token encoding or to the sealed layout would silently make every stored value
//! and every hidden name unreadable. The vectors were generated once (run with
//! `SAMEROOT_WRITE_VECTORS=1` to create `seal-v2.json` when it doesn't exist) and are
//! checked in; this test only compares. `seal.json` holds a value of version 1, which
//! the sealer no longer writes, so it cannot be made again.
//!
//! The version 2 vectors are made with a fixed nonce by a second construction of the
//! format, here in the test, independent of the sealer: the sealer must agree with it.

use std::path::PathBuf;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sameroot_seal::{
    MAGIC_V2, MemoryKey, SealedSubspace, is_hidden_path, is_sealed, sealed_key_id,
};
use serde_json::{Value as Json, json};

const KEY: [u8; 32] = [0x71; 32];
const DB: [u8; 32] = [0x72; 32];
const PATHS: &[&str] = &["notes/topic", "projects/apollo/plan", "a"];
const PLAINTEXT: &[u8] = b"{\"$sameroot\":1,\"key\":\"notes/topic\",\"value\":\"remember this\"}";
const NONCE_V2: [u8; 24] = [0x73; 24];
const OWNER_KEY_V2: [u8; 32] = [0x74; 32];
const WRITER_V2: [u8; 32] = [0x75; 32];
const SUBSPACES_V2: &[&str] = &[
    "shared",
    "7474747474747474747474747474747474747474747474747474747474747474",
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name)
}

#[test]
fn seal_vectors_match() {
    let key = MemoryKey::from_bytes(&KEY).unwrap();
    let hidden: serde_json::Map<String, Json> = PATHS
        .iter()
        .map(|p| (p.to_string(), json!(key.hide_path(p))))
        .collect();
    let stored: Json =
        serde_json::from_str(&std::fs::read_to_string(vector_file("seal.json")).unwrap()).unwrap();
    assert_eq!(stored["keyId"], json!(key.id_hex()), "key id");
    assert_eq!(stored["hiddenPaths"], Json::Object(hidden), "hidden names");
    let sealed = unhex(stored["sealed"].as_str().unwrap());
    assert!(is_sealed(&sealed));
    assert_eq!(sealed_key_id(&sealed), Some(key.id_hex()));
    for subspace in [SealedSubspace::Shared, SealedSubspace::Owner([0x74; 32])] {
        assert_eq!(
            key.open(&DB, &subspace, PATHS[0], &sealed).unwrap(),
            PLAINTEXT,
            "a stored value of version 1 still opens"
        );
    }
    assert!(
        key.open(&DB, &SealedSubspace::Shared, PATHS[1], &sealed)
            .is_err()
    );
    assert!(
        key.open(&[0; 32], &SealedSubspace::Shared, PATHS[0], &sealed)
            .is_err()
    );
    for p in stored["hiddenPaths"].as_object().unwrap().values() {
        assert!(is_hidden_path(p.as_str().unwrap()));
    }
}

fn subspace_tag(subspace: &str) -> Vec<u8> {
    if subspace == "shared" {
        vec![0x00]
    } else {
        [vec![0x01], unhex(subspace)].concat()
    }
}

fn associated_data_v2(origin: &[u8; 32], subspace: &str, path: &str) -> Vec<u8> {
    [
        &b"sameroot sealed value 2\0"[..],
        origin,
        &subspace_tag(subspace),
        path.as_bytes(),
    ]
    .concat()
}

fn independent_seal_v2(nonce: &[u8; 24], subspace: &str, path: &str) -> Vec<u8> {
    let key = MemoryKey::from_bytes(&KEY).unwrap();
    let ciphertext = XChaCha20Poly1305::new((&KEY).into())
        .encrypt(
            &XNonce::try_from(&nonce[..]).unwrap(),
            Payload {
                msg: PLAINTEXT,
                aad: &associated_data_v2(&DB, subspace, path),
            },
        )
        .unwrap();
    [&b"SRS2"[..], &key.id(), nonce, &ciphertext].concat()
}

fn independent_open_v2(sealed: &[u8], subspace: &str, path: &str) -> Option<Vec<u8>> {
    if !sealed.starts_with(b"SRS2") || sealed.len() <= 36 {
        return None;
    }
    XChaCha20Poly1305::new((&KEY).into())
        .decrypt(
            &XNonce::try_from(&sealed[12..36]).unwrap(),
            Payload {
                msg: &sealed[36..],
                aad: &associated_data_v2(&DB, subspace, path),
            },
        )
        .ok()
}

#[test]
fn seal_vectors_of_version_2_match() {
    let key = MemoryKey::from_bytes(&KEY).unwrap();
    let writer_hidden: serde_json::Map<String, Json> = PATHS
        .iter()
        .map(|p| {
            (
                p.to_string(),
                json!(key.hide_path_for_writer(&WRITER_V2, p)),
            )
        })
        .collect();
    let file = vector_file("seal-v2.json");
    if !file.exists() {
        assert!(
            std::env::var("SAMEROOT_WRITE_VECTORS").is_ok(),
            "vectors/seal-v2.json is missing; generate it once with SAMEROOT_WRITE_VECTORS=1"
        );
        let cases: Vec<Json> = SUBSPACES_V2
            .iter()
            .map(|subspace| {
                json!({
                    "subspace": subspace,
                    "path": PATHS[0],
                    "sealed": hex(&independent_seal_v2(&NONCE_V2, subspace, PATHS[0])),
                })
            })
            .collect();
        let v = json!({
            "description": "sameroot-seal version 2 known answers: sealed values made with the fixed key, origin, nonce and plaintext below, one for each subspace (`shared`, or an owner key in hex); and hidden names for one writer.",
            "key": hex(&KEY),
            "keyId": key.id_hex(),
            "origin": hex(&DB),
            "nonce": hex(&NONCE_V2),
            "plaintext": String::from_utf8(PLAINTEXT.to_vec()).unwrap(),
            "sealed": cases,
            "writer": hex(&WRITER_V2),
            "writerHiddenPaths": writer_hidden,
        });
        std::fs::write(&file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let stored: Json = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(stored["keyId"], json!(key.id_hex()), "key id");
    assert_eq!(stored["origin"], json!(hex(&DB)));
    assert_eq!(stored["nonce"], json!(hex(&NONCE_V2)));
    assert_eq!(stored["writer"], json!(hex(&WRITER_V2)));
    assert_eq!(
        stored["writerHiddenPaths"],
        Json::Object(writer_hidden),
        "hidden names for a writer"
    );
    let cases = stored["sealed"].as_array().unwrap();
    assert_eq!(cases.len(), SUBSPACES_V2.len());
    for (case, subspace_text) in cases.iter().zip(SUBSPACES_V2) {
        assert_eq!(case["subspace"], json!(subspace_text));
        let path = case["path"].as_str().unwrap();
        let sealed = unhex(case["sealed"].as_str().unwrap());
        assert_eq!(
            sealed,
            independent_seal_v2(&NONCE_V2, subspace_text, path),
            "exact bytes"
        );
        assert!(sealed.starts_with(MAGIC_V2));
        assert_eq!(sealed_key_id(&sealed), Some(key.id_hex()));
        let subspace: SealedSubspace = subspace_text.parse().unwrap();
        assert_eq!(key.open(&DB, &subspace, path, &sealed).unwrap(), PLAINTEXT);
        let other_subspace = if subspace == SealedSubspace::Shared {
            SealedSubspace::Owner(OWNER_KEY_V2)
        } else {
            SealedSubspace::Shared
        };
        assert!(key.open(&DB, &other_subspace, path, &sealed).is_err());
        assert!(key.open(&DB, &subspace, PATHS[1], &sealed).is_err());
        assert!(key.open(&[0; 32], &subspace, path, &sealed).is_err());

        let fresh = key.seal(&DB, &subspace, path, PLAINTEXT);
        assert_eq!(
            independent_open_v2(&fresh, subspace_text, path).as_deref(),
            Some(PLAINTEXT),
            "the sealer writes the format of version 2"
        );
    }
}

/// Inputs around the header length are refused without a panic.
#[test]
fn short_inputs_are_refused() {
    let key = MemoryKey::from_bytes(&KEY).unwrap();
    let subspace = SealedSubspace::Shared;
    let sealed = key.seal(&DB, &subspace, "a", b"x");
    for n in 0..sealed.len() {
        let cut = &sealed[..n];
        assert!(key.open(&DB, &subspace, "a", cut).is_err(), "{n} bytes");
    }
    assert!(!is_sealed(b"SRS1"));
    assert!(!is_sealed(b"SRS2"));
}
