//! A verified read: the bytes a reader needs to check one entry without trusting the
//! node that serves them.
//!
//! The node sends a [`ReadProof`] (its local `prove` request). The reader runs
//! [`verify_read`] in its own process against a ledger root that it chose, for
//! example the root that another machine shows. The checks:
//!
//! - **genesis**: the genesis is signed by its owner and hashes to the database id
//!   that the entry names. This gives the owner key.
//! - **certificates**: every certificate of the chain is signed by its issuer, each
//!   link certifies the issuer of the next one, and each certificate covers the entry
//!   (database, subspace, path prefix, operation, and a window that holds the entry
//!   time). The top issuer is the chain root.
//! - **rules**: the database admits the entry: [`verify_entry`] with the genesis,
//!   that is the signature, the chain, the limits and the owner's access and validity
//!   programs.
//! - **entry signature**: the signer's signature over the entry id verifies.
//! - **record id**: the id that the node gives is the hash of the entry.
//! - **key**: the entry is at the path that the reader asked for, and in the asked
//!   subspace when the reader names one. An entry of another key does not answer the
//!   read, however sound it is.
//! - **value**: the value bytes have the size and the hash that the entry states.
//! - **inclusion**: the proof leads from the entry id to the chosen root.
//!
//! Certificates are not ledger records, so they have no proofs of inclusion. The
//! entry id commits to the leaf certificate id, and each certificate commits to the
//! id of its parent. So the inclusion of the entry also fixes its chain.
//!
//! What a verified read does not show (design 0003 §4.4): that the entry is the
//! current value of its key, or that no void of its chain and no negation of it is in
//! the ledger. A proof of inclusion is relative to its root only.
//!
//! This is a local encoding, not part of the format or the sync protocol.

use std::collections::HashMap;

use crate::cbor::{self, Map, Value};
use crate::cert::{SignedCert, authority};
use crate::entry::{Op, Path, SignedEntry, Subspace};
use crate::fields::{Fields, FormatError, digest_value};
use crate::genesis::SignedGenesis;
use crate::hash::Digest;
use crate::identity::PublicKey;
use crate::ledger::{Kind, Proof};
use crate::verify::{verify_entry, verify_value};

const READ_PROOF_FIELDS: &[&str] = &[
    "v", "id", "entry", "value", "certs", "genesis", "root", "count", "proof",
];

/// What a node sends for a verified read of one entry. All objects are in their
/// canonical bytes, so the reader decodes and checks them itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadProof {
    /// The record id that the node gives for the entry.
    pub record_id: Digest,
    /// The signed entry (`SignedEntry::encode`).
    pub entry: Vec<u8>,
    /// The value of a put, when the node holds it.
    pub value: Option<Vec<u8>>,
    /// The certificates of the entry's chain (`SignedCert::encode`), leaf first.
    pub certificates: Vec<Vec<u8>>,
    /// The signed genesis of the database (`SignedGenesis::encode`).
    pub genesis: Vec<u8>,
    /// The node's ledger root (the record root) when it made the proof.
    pub root: Digest,
    /// The number of records under that root.
    pub count: u64,
    /// The proof of inclusion of the entry under `root`.
    pub inclusion: Proof,
}

impl ReadProof {
    /// Canonical bytes `{ "v": 1, "id", "entry", "value"?, "certs", "genesis", "root",
    /// "count", "proof" }`.
    pub fn encode(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("v", Value::Uint(1))
            .insert("id", digest_value(&self.record_id))
            .insert("entry", Value::Bytes(self.entry.clone()))
            .insert_opt("value", self.value.clone().map(Value::Bytes))
            .insert(
                "certs",
                Value::Array(
                    self.certificates
                        .iter()
                        .map(|c| Value::Bytes(c.clone()))
                        .collect(),
                ),
            )
            .insert("genesis", Value::Bytes(self.genesis.clone()))
            .insert("root", digest_value(&self.root))
            .insert("count", Value::Uint(self.count))
            .insert("proof", self.inclusion.to_value());
        cbor::encode(&Value::Map(m))
    }

    /// Strict decode of [`ReadProof::encode`]. It does not decode or check the objects
    /// inside: [`verify_read`] does that.
    pub fn decode(bytes: &[u8]) -> Result<ReadProof, FormatError> {
        let value = cbor::decode(bytes)?;
        let fields = Fields::new("read proof", &value, READ_PROOF_FIELDS)?;
        fields.version(1)?;
        let certificates = fields
            .array("certs")?
            .iter()
            .map(|c| match c {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(FormatError::WrongType {
                    object: "read proof",
                    field: "certs",
                }),
            })
            .collect::<Result<_, _>>()?;
        let value_bytes = match fields.opt_value("value") {
            None => None,
            Some(_) => Some(fields.bytes("value")?.to_vec()),
        };
        Ok(ReadProof {
            record_id: fields.digest("id")?,
            entry: fields.bytes("entry")?.to_vec(),
            value: value_bytes,
            certificates,
            genesis: fields.bytes("genesis")?.to_vec(),
            root: fields.digest("root")?,
            count: fields.uint("count")?,
            inclusion: Proof::from_value(fields.value("proof")?)?,
        })
    }
}

/// The result of each check of [`verify_read`]. The module documentation tells what
/// each one proves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadChecks {
    /// The genesis is signed by its owner and hashes to the entry's database id.
    pub genesis: bool,
    /// The certificate chain is valid and covers the entry.
    pub certificates: bool,
    /// The database's rules admit the entry.
    pub rules: bool,
    /// The signer's signature over the entry id verifies.
    pub entry_signature: bool,
    /// The record id that the node gives is the hash of the entry.
    pub record_id: bool,
    /// The value matches the entry (true for an entry without a value).
    pub value: bool,
    /// The entry is at the asked key.
    pub key: bool,
    /// The entry is in the ledger with the chosen root.
    pub inclusion: bool,
}

impl ReadChecks {
    /// True when every check passes.
    pub fn all_pass(&self) -> bool {
        self.genesis
            && self.certificates
            && self.rules
            && self.entry_signature
            && self.record_id
            && self.value
            && self.key
            && self.inclusion
    }
}

/// What [`verify_read`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadVerdict {
    /// The result of each check.
    pub checks: ReadChecks,
    /// One sentence for each check that failed.
    pub failures: Vec<String>,
    /// The entry.
    pub entry: SignedEntry,
    /// The entry id, computed by the reader.
    pub record_id: Digest,
    /// The root that the inclusion was checked against.
    pub root: Digest,
    /// The database id that the genesis hashes to, when the genesis decodes.
    pub database: Option<Digest>,
    /// The owner key of the genesis, when the genesis decodes.
    pub owner: Option<PublicKey>,
    /// The top issuer of the chain (the signer for an entry without a certificate),
    /// when the chain is valid.
    pub chain_root: Option<PublicKey>,
    /// The certificates of the chain that decode, leaf first.
    pub certificates: Vec<SignedCert>,
    /// The value, only when the value check passes.
    pub value: Option<Vec<u8>>,
}

impl ReadVerdict {
    /// True when every check passes.
    pub fn verified(&self) -> bool {
        self.checks.all_pass()
    }

    /// True when the chain root is the owner of the database: the owner delegated
    /// the signer, or the owner signed the entry.
    pub fn delegated_by_owner(&self) -> bool {
        self.chain_root.is_some() && self.chain_root == self.owner
    }
}

/// The key that a reader asked the node for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskedKey {
    /// The database, when the reader knows its id (`None`: any database). Give the
    /// full id that the reader chose, not one that the node names, so that a node
    /// cannot answer with a sound entry of another database.
    pub database: Option<Digest>,
    /// The subspace, when the reader knows it (`None`: any subspace).
    pub subspace: Option<Subspace>,
    /// The path.
    pub path: Path,
}

/// Checks a [`ReadProof`] for the key `asked` against `root`, in the caller's
/// process. The node is not trusted: every object is decoded and checked here. Only
/// an entry that does not decode is an error; every other problem gives a failed
/// check.
pub fn verify_read(
    proof: &ReadProof,
    root: &Digest,
    asked: &AskedKey,
) -> Result<ReadVerdict, FormatError> {
    let entry = SignedEntry::decode(&proof.entry)?;
    let header = &entry.header;
    let record_id = entry.id();
    let mut checks = ReadChecks::default();
    let mut failures = Vec::new();

    let genesis = match SignedGenesis::decode(&proof.genesis) {
        Ok(genesis) => Some(genesis),
        Err(e) => {
            failures.push(format!("the genesis does not decode or verify: {e}"));
            None
        }
    };
    if let Some(genesis) = &genesis {
        checks.genesis = genesis.id() == header.db;
        if !checks.genesis {
            failures.push("the genesis is not the genesis of the entry's database".into());
        }
    }

    let mut certificates = Vec::new();
    let mut certificates_decode = true;
    for bytes in &proof.certificates {
        match SignedCert::decode(bytes) {
            Ok(certificate) => certificates.push(certificate),
            Err(e) => {
                certificates_decode = false;
                failures.push(format!("a certificate does not decode: {e}"));
            }
        }
    }
    let by_id: HashMap<Digest, SignedCert> =
        certificates.iter().map(|c| (c.id(), c.clone())).collect();
    let lookup = |id: &Digest| by_id.get(id).cloned();
    let chain_root = match authority(header, &lookup) {
        Ok(chain_root) => Some(chain_root),
        Err(e) => {
            failures.push(format!("the certificate chain: {e}"));
            None
        }
    };
    checks.certificates = certificates_decode && chain_root.is_some();

    checks.rules = match &genesis {
        Some(genesis) => match verify_entry(&genesis.genesis, &genesis.id(), &entry, &lookup) {
            Ok(_) => true,
            Err(e) => {
                failures.push(format!("the database's rules refuse the entry: {e}"));
                false
            }
        },
        None => false,
    };

    checks.entry_signature = header.signer.verify(&record_id, &entry.sig).is_ok();
    if !checks.entry_signature {
        failures.push("the signer's signature does not verify".into());
    }

    checks.record_id = proof.record_id == record_id;
    if !checks.record_id {
        failures.push("the record id that the node gives is not the hash of the entry".into());
    }

    checks.value = match (header.op, &proof.value) {
        (Op::Put, Some(value)) => verify_value(header, value),
        (Op::Put, None) => false,
        (_, value) => value.is_none(),
    };
    if !checks.value {
        failures.push(match (header.op, &proof.value) {
            (Op::Put, None) => "the node did not send the value".to_owned(),
            _ => "the value does not match the entry".to_owned(),
        });
    }

    checks.key = asked.database.is_none_or(|database| database == header.db)
        && header.path == asked.path
        && asked
            .subspace
            .is_none_or(|subspace| subspace == header.subspace);
    if !checks.key {
        failures.push("the entry is not at the asked key (database, subspace and path)".into());
    }

    checks.inclusion = proof
        .inclusion
        .proves_inclusion(root, Kind::Entry, &record_id);
    if !checks.inclusion {
        failures.push("the proof does not lead from the entry to the root".into());
    }

    let chain = chain_of(header.cert, &by_id);
    Ok(ReadVerdict {
        checks,
        failures,
        record_id,
        root: *root,
        database: genesis.as_ref().map(SignedGenesis::id),
        owner: genesis.as_ref().map(|g| g.genesis.owner),
        chain_root,
        certificates: chain,
        value: checks.value.then(|| proof.value.clone()).flatten(),
        entry,
    })
}

fn chain_of(leaf: Option<Digest>, by_id: &HashMap<Digest, SignedCert>) -> Vec<SignedCert> {
    let mut chain = Vec::new();
    let mut next = leaf;
    while let Some(id) = next
        && chain.len() < crate::cert::MAX_CHAIN
    {
        let Some(certificate) = by_id.get(&id) else {
            break;
        };
        chain.push(certificate.clone());
        next = certificate.cert.parent;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{Area, Cert};
    use crate::entry::{Header, Path, Subspace, value_hash};
    use crate::genesis::Genesis;
    use crate::identity::SecretKey;
    use crate::ledger::Trie;
    use crate::logic::presets;

    struct Fixture {
        owner: SecretKey,
        device: SecretKey,
        agent: SecretKey,
        genesis: SignedGenesis,
        device_certificate: SignedCert,
        agent_certificate: SignedCert,
    }

    fn certificate(
        issuer: &SecretKey,
        subject: &SecretKey,
        parent: Option<Digest>,
        db: Digest,
        owner: &SecretKey,
        window: (u64, u64),
        name: &str,
    ) -> SignedCert {
        Cert {
            issuer: issuer.public(),
            subject: subject.public(),
            parent,
            db,
            area: Area {
                subspace: Subspace::Owner(owner.public()),
                path_prefix: Path::default(),
                ops: vec![Op::Put, Op::Delete],
            },
            not_before: window.0,
            not_after: window.1,
            name: Some(name.into()),
            endpoint: None,
        }
        .sign(issuer)
    }

    fn fixture() -> Fixture {
        let owner = SecretKey::from_seed([1; 32]);
        let device = SecretKey::from_seed([2; 32]);
        let agent = SecretKey::from_seed([3; 32]);
        let mut genesis = Genesis::new("t", owner.public(), presets::own_subspace(), 1);
        genesis.nonce = [0; 16];
        let genesis = genesis.sign(&owner);
        let db = genesis.id();
        let device_certificate =
            certificate(&owner, &device, None, db, &owner, (0, 10_000), "laptop");
        let agent_certificate = certificate(
            &device,
            &agent,
            Some(device_certificate.id()),
            db,
            &owner,
            (0, 10_000),
            "agent",
        );
        Fixture {
            owner,
            device,
            agent,
            genesis,
            device_certificate,
            agent_certificate,
        }
    }

    fn put(db: Digest, owner: &SecretKey, signer: &SecretKey, cert: Option<Digest>) -> Header {
        Header {
            db,
            subspace: Subspace::Owner(owner.public()),
            path: Path::from_strs(["demo", "greeting"]),
            op: Op::Put,
            ts: 500,
            exp: None,
            value_size: 5,
            value_hash: value_hash(b"hello"),
            target: None,
            signer: signer.public(),
            cert,
            work: 0,
        }
    }

    fn read_proof(
        f: &Fixture,
        entry: &SignedEntry,
        certificates: &[&SignedCert],
        others: usize,
    ) -> ReadProof {
        let trie = Trie::build(
            (0..others as u64)
                .map(|n| (Kind::Entry, Digest::derive("other", &n.to_be_bytes())))
                .chain([(Kind::Entry, entry.id())]),
        );
        ReadProof {
            record_id: entry.id(),
            entry: entry.encode(),
            value: Some(b"hello".to_vec()),
            certificates: certificates.iter().map(|c| c.encode()).collect(),
            genesis: f.genesis.encode(),
            root: trie.root(),
            count: trie.count() as u64,
            inclusion: trie.prove(&entry.id()),
        }
    }

    fn greeting(f: &Fixture) -> AskedKey {
        AskedKey {
            database: Some(f.genesis.id()),
            subspace: Some(Subspace::Owner(f.owner.public())),
            path: Path::from_strs(["demo", "greeting"]),
        }
    }

    fn agent_proof(f: &Fixture) -> ReadProof {
        let entry = put(
            f.genesis.id(),
            &f.owner,
            &f.agent,
            Some(f.agent_certificate.id()),
        )
        .sign(&f.agent);
        read_proof(
            f,
            &entry,
            &[&f.agent_certificate, &f.device_certificate],
            200,
        )
    }

    #[test]
    fn read_proofs_round_trip_through_their_encoding() {
        let f = fixture();
        let proof = agent_proof(&f);
        assert_eq!(ReadProof::decode(&proof.encode()).unwrap(), proof);
        let without_value = ReadProof {
            value: None,
            ..proof.clone()
        };
        assert_eq!(
            ReadProof::decode(&without_value.encode()).unwrap(),
            without_value
        );
        let mut trailing = proof.encode();
        trailing.push(0);
        assert!(ReadProof::decode(&trailing).is_err());
    }

    #[test]
    fn an_agent_write_under_the_owners_delegation_verifies() {
        let f = fixture();
        let proof = agent_proof(&f);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(verdict.verified(), "{:?}", verdict.failures);
        assert!(verdict.failures.is_empty());
        assert!(verdict.delegated_by_owner());
        assert_eq!(verdict.owner, Some(f.owner.public()));
        assert_eq!(verdict.database, Some(f.genesis.id()));
        assert_eq!(verdict.value.as_deref(), Some(&b"hello"[..]));
        let names: Vec<_> = verdict
            .certificates
            .iter()
            .map(|c| c.cert.name.clone().unwrap())
            .collect();
        assert_eq!(names, ["agent", "laptop"]);
    }

    #[test]
    fn the_owners_own_write_verifies_without_certificates() {
        let f = fixture();
        let entry = put(f.genesis.id(), &f.owner, &f.owner, None).sign(&f.owner);
        let proof = read_proof(&f, &entry, &[], 3);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(verdict.verified(), "{:?}", verdict.failures);
        assert!(verdict.delegated_by_owner());
        assert!(verdict.certificates.is_empty());
    }

    #[test]
    fn another_root_fails_only_the_inclusion() {
        let f = fixture();
        let proof = agent_proof(&f);
        let mut other_root = proof.root;
        other_root.0[0] ^= 1;
        let verdict = verify_read(&proof, &other_root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.inclusion);
        assert_eq!(
            verdict.checks,
            ReadChecks {
                inclusion: false,
                ..all_passed()
            }
        );
        assert!(!verdict.verified());
        assert_eq!(verdict.root, other_root);
        let empty = Trie::new().root();
        assert!(
            !verify_read(&proof, &empty, &greeting(&f))
                .unwrap()
                .checks
                .inclusion
        );
    }

    fn all_passed() -> ReadChecks {
        ReadChecks {
            genesis: true,
            certificates: true,
            rules: true,
            entry_signature: true,
            record_id: true,
            value: true,
            key: true,
            inclusion: true,
        }
    }

    #[test]
    fn a_changed_entry_byte_fails_the_signature_and_the_inclusion() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        let mut entry = SignedEntry::decode(&proof.entry).unwrap();
        entry.header.ts += 1;
        proof.entry = entry.encode();
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.entry_signature);
        assert!(!verdict.checks.rules);
        assert!(!verdict.checks.record_id);
        assert!(!verdict.checks.inclusion);
        assert!(!verdict.verified());

        let mut flipped = agent_proof(&f);
        let last = flipped.entry.len() - 1;
        flipped.entry[last] ^= 1;
        let verdict = verify_read(&flipped, &flipped.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.entry_signature);
        assert!(verdict.checks.record_id, "the signature is not in the id");
        assert!(!verdict.verified());
    }

    #[test]
    fn a_changed_value_is_not_shown() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        proof.value = Some(b"hellO".to_vec());
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert_eq!(
            verdict.checks,
            ReadChecks {
                value: false,
                ..all_passed()
            }
        );
        assert_eq!(verdict.value, None);
        proof.value = None;
        assert!(
            !verify_read(&proof, &proof.root, &greeting(&f))
                .unwrap()
                .checks
                .value
        );
    }

    #[test]
    fn a_wrong_record_id_from_the_node_is_noticed() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        proof.record_id = Digest::ZERO;
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert_eq!(
            verdict.checks,
            ReadChecks {
                record_id: false,
                ..all_passed()
            }
        );
    }

    #[test]
    fn a_certificate_from_a_key_that_is_not_the_owner_fails_the_rules() {
        let f = fixture();
        let stranger = SecretKey::from_seed([9; 32]);
        let forged = certificate(
            &stranger,
            &f.agent,
            None,
            f.genesis.id(),
            &f.owner,
            (0, 10_000),
            "agent",
        );
        let entry = put(f.genesis.id(), &f.owner, &f.agent, Some(forged.id())).sign(&f.agent);
        let proof = read_proof(&f, &entry, &[&forged], 20);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(verdict.checks.certificates, "the chain itself is sound");
        assert!(!verdict.checks.rules);
        assert!(!verdict.delegated_by_owner());
        assert_eq!(verdict.chain_root, Some(stranger.public()));
        assert!(!verdict.verified());
    }

    #[test]
    fn a_certificate_with_a_bad_signature_fails_the_chain() {
        let f = fixture();
        let mut tampered = f.device_certificate.clone();
        tampered.sig = f.device.sign(&tampered.id());
        let entry = put(
            f.genesis.id(),
            &f.owner,
            &f.agent,
            Some(f.agent_certificate.id()),
        )
        .sign(&f.agent);
        let proof = read_proof(&f, &entry, &[&f.agent_certificate, &tampered], 20);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.certificates);
        assert!(!verdict.checks.rules);
        assert!(!verdict.verified());
    }

    #[test]
    fn an_expired_certificate_fails_the_chain() {
        let f = fixture();
        let expired = certificate(
            &f.owner,
            &f.device,
            None,
            f.genesis.id(),
            &f.owner,
            (0, 400),
            "laptop",
        );
        let entry = put(f.genesis.id(), &f.owner, &f.device, Some(expired.id())).sign(&f.device);
        let proof = read_proof(&f, &entry, &[&expired], 20);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.certificates);
        assert!(!verdict.checks.rules);
        assert!(verdict.checks.inclusion);
        assert!(!verdict.verified());
        assert_eq!(verdict.chain_root, None);
    }

    #[test]
    fn a_missing_certificate_fails_the_chain() {
        let f = fixture();
        let entry = put(
            f.genesis.id(),
            &f.owner,
            &f.agent,
            Some(f.agent_certificate.id()),
        )
        .sign(&f.agent);
        let proof = read_proof(&f, &entry, &[&f.agent_certificate], 20);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.certificates);
        assert!(!verdict.verified());
    }

    #[test]
    fn a_certificate_that_does_not_decode_fails_the_chain() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        proof.certificates.push(vec![0xff]);
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.certificates);
        assert!(verdict.checks.rules);
        assert!(!verdict.verified());
    }

    #[test]
    fn the_genesis_of_another_database_fails_the_genesis_and_the_rules() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        let mut other = Genesis::new("other", f.owner.public(), presets::own_subspace(), 1);
        other.nonce = [7; 16];
        proof.genesis = other.sign(&f.owner).encode();
        let verdict = verify_read(&proof, &proof.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.genesis);
        assert!(!verdict.checks.rules);
        assert!(!verdict.verified());

        let mut forged_signature = agent_proof(&f);
        let last = forged_signature.genesis.len() - 1;
        forged_signature.genesis[last] ^= 1;
        let verdict =
            verify_read(&forged_signature, &forged_signature.root, &greeting(&f)).unwrap();
        assert!(!verdict.checks.genesis);
        assert_eq!(verdict.owner, None);
        assert!(!verdict.verified());
    }

    #[test]
    fn an_entry_of_another_key_does_not_answer_the_read() {
        let f = fixture();
        let proof = agent_proof(&f);
        let other_path = AskedKey {
            path: Path::from_strs(["demo", "other"]),
            ..greeting(&f)
        };
        let verdict = verify_read(&proof, &proof.root, &other_path).unwrap();
        assert_eq!(
            verdict.checks,
            ReadChecks {
                key: false,
                ..all_passed()
            }
        );
        let other_subspace = AskedKey {
            subspace: Some(Subspace::Shared),
            ..greeting(&f)
        };
        assert!(
            !verify_read(&proof, &proof.root, &other_subspace)
                .unwrap()
                .checks
                .key
        );
        let other_database = AskedKey {
            database: Some(Digest::ZERO),
            ..greeting(&f)
        };
        assert!(
            !verify_read(&proof, &proof.root, &other_database)
                .unwrap()
                .checks
                .key
        );
        let any_subspace = AskedKey {
            subspace: None,
            ..greeting(&f)
        };
        assert!(
            verify_read(&proof, &proof.root, &any_subspace)
                .unwrap()
                .verified()
        );
    }

    #[test]
    fn an_entry_that_does_not_decode_is_an_error() {
        let f = fixture();
        let mut proof = agent_proof(&f);
        proof.entry = vec![0xa0];
        assert!(verify_read(&proof, &proof.root, &greeting(&f)).is_err());
    }
}
