//! `sameroot` — the command-line tool (`docs/design/0001-architecture.md` §4).
//!
//! Talks to the local `samerootd` over its socket, and carries the owner tools: the
//! owner key never enters the node (design §6); it lives in `$SAMEROOT_OWNER_HOME`
//! (default `~/.sameroot-owner`) and signs the genesis and device certificates.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::ExitCode;

use sameroot_core::cbor::{Map, Value};
use sameroot_core::hash::{hex, unhex};
use sameroot_core::ledger::{Kind, Trie};
use sameroot_core::succession::{self, Carried, Cut};
use sameroot_core::{
    Area, AskedKey, Cert, Digest, Genesis, Keep, NegateRight, Op, Path, PublicKey, ReadProof,
    ReadVerdict, Resolution, Rule, SecretKey, SignedCert, SignedGenesis, Subspace, Void, now_ms,
    verify_read,
};
use sameroot_rpc::{Fields, request};

const USAGE: &str = "usage: sameroot <command>

  --version                       the version of this tool

node:
  status                          node version, databases, peers, state hashes
                                  (the full ledger root on the root: line),
                                  write errors
  put <path> <value> [--shared]   write (signed by this node's device key);
                                  --shared: in the shared subspace
  get <path> [--subspace <hex>|--shared]
                                  read the current value (--shared: in the shared
                                  subspace)
  del <path> [--shared]           delete (a signed tombstone)
  prove <path> [--subspace <hex>|--shared] [--root <hex>]
                                  check the current entry here, without trusting
                                  the node: genesis, certificates, rules,
                                  signature, record id, value, and the proof of
                                  inclusion against --root (default: the node's
                                  root). The exit code is 1 when a check fails
  negate <entry-id>               negate one entry (it stays in the ledger, loses its effect)
  list [prefix] [--all|--shared]  list current values in this node's subspace
                                  (--all: every subspace, strangers' included;
                                  --shared: the shared subspace)
  invite [--public]               print an invite to the database; --public: the
                                  short form with the database id only, for public
                                  discovery
  join <invite>                   replicate a database through a peer, or, with the
                                  short form, through the holders that announce it
                                  in the public DHT
  join --cancel <db id>           stop a join with the database id only that still
                                  waits (an id prefix will do)
  peers                           the known holders of the database, and how each
                                  was found
  discover public [on|off]        announce the database in the public DHT and find
                                  its holders there (on), or stop (off; the default)
  offline [on|off]                close every peer connection and stop dialling (on),
                                  or reconnect (off); writes stay local meanwhile.
                                  A restart of the node turns it off
  cert add <hex>                  install a delegation certificate
  late [--resubmit]               this node's writes that reached a succeeded database
                                  after its cut; --resubmit writes them anew in the
                                  successor
  gc <db> [--force]               collect a succeeded database down to its stub
                                  (after its 14-day read-only grace, unless --force)
  certs                           the certificates of the database
  void <cert> [--keep-before now|MS] [--before MS] [--total] [--owner] [--yes]
                                  revoke a certificate (an id prefix will do):
                                  entries this node saw before --keep-before
                                  (default: now) are kept, later ones dropped;
                                  --total drops everything under it. Signed by this
                                  node's device, or by the owner key with --owner.
                                  Without --yes it only shows the plan.
options: --db <id-prefix>  (needed when the node holds several databases; not with
                            owner create-db)
         --shared works only with put, get, del, list and prove

owner (the owner key stays out of the node):
  owner init                      create the owner key
  owner create-db <name> [--max-value BYTES] [--access RULE] [--writers HEX,HEX]
                  [--put-only] [--resolution lww|earliest|collection]
                  [--negate author|owner|both] [--price BITS]
                  [--price-above BYTES:BITS] [--rules FILE]
                                  create a database and delegate this node's device
                                  (largest value: 1 MiB unless set). RULE, the rule
                                  that every node enforces on each write:
                                    own-subspace (default): each key writes its own
                                    owner-only: the owner and its delegates
                                    writers: the keys of --writers and their delegates
                                    public-shared: anyone, in the shared subspace
                                    shared-writers: the keys of --writers, in the
                                      shared subspace
                                    namespace-per-writer: anyone, in the shared
                                      subspace under agents/<own key hex>/
                                    open-project: the owner and its delegates write
                                      the owner's subspace, anyone writes under
                                      agents/<own key hex>/ for a price; the owner
                                      may negate (default: --price 20 --negate both)
                                  --put-only refuses deletions and negations.
                                  --price: each write needs work, BITS leading zero
                                  bits (20: less than a second, each bit doubles it).
                                  Free: the owner and its delegates in the owner's
                                  subspace;
                                  --price-above: the price of larger values.
                                  --rules: the access and validity programs from a
                                  JSON file (docs/operations.md).
                                  Other arguments and --option=value are refused.
  owner delegate <db> <device> [--days N] [--name X]
                                  print a certificate for another device
  owner succeed [--days N] [--yes]
                                  succession (rewrite mode): a new database carrying
                                  the owner's state at a cut, with the devices'
                                  grants (renewed for N days with --days, else
                                  keeping their ends); the old one turns read-only.
                                  Without --yes it only shows the plan";

/// The first `n` characters of `s`, or all of it if shorter (ids are hex; "shared"
/// and "?" are shorter than an id prefix).
fn short(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

fn home() -> PathBuf {
    std::env::var_os("SAMEROOT_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".sameroot"))
}

fn owner_home() -> PathBuf {
    std::env::var_os("SAMEROOT_OWNER_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".sameroot-owner")
        })
}

fn rpc(req: Map) -> Result<Map, String> {
    let socket = home().join("samerootd.sock");
    let resp = sameroot_rpc::call(&socket, &req).map_err(|e| {
        format!(
            "no node at {} ({e}) — is samerootd running?",
            socket.display()
        )
    })?;
    match resp.flag("ok") {
        Some(true) => Ok(resp),
        _ => Err(resp.text("error").unwrap_or("request failed").to_owned()),
    }
}

fn owner_key() -> Result<SecretKey, String> {
    owner_key_at(&owner_home().join("owner.key"))
}

/// The owner key in the file at `path`. A file that the group or others can read or
/// write is refused, as `ssh` refuses a private key.
fn owner_key_at(path: &std::path::Path) -> Result<SecretKey, String> {
    let mut key_file = std::fs::File::open(path).map_err(|_| {
        format!(
            "no owner key at {} — run `sameroot owner init`",
            path.display()
        )
    })?;
    let metadata = key_file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    sameroot_seal::refuse_key_open_to_others(path, &metadata).map_err(|e| e.to_string())?;
    let mut key_bytes = Vec::new();
    std::io::Read::read_to_end(&mut key_file, &mut key_bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(SecretKey::from_seed(
        key_bytes
            .try_into()
            .map_err(|_| "owner key is not 32 bytes")?,
    ))
}

fn device_cert(
    owner: &SecretKey,
    db: Digest,
    device: PublicKey,
    days: u64,
    name: Option<String>,
) -> SignedCert {
    let now = now_ms();
    Cert {
        issuer: owner.public(),
        subject: device,
        parent: None,
        db,
        area: Area {
            subspace: Subspace::Owner(owner.public()),
            path_prefix: Path::default(),
            ops: vec![Op::Put, Op::Delete, Op::Negate],
        },
        not_before: now.saturating_sub(5 * 60 * 1000),
        not_after: now.saturating_add(days.saturating_mul(24 * 3600 * 1000)),
        name,
        endpoint: None,
    }
    .sign(owner)
}

/// A time on the command line: `now` or milliseconds since the epoch.
fn parse_time(s: &str) -> Result<u64, String> {
    if s == "now" {
        Ok(now_ms())
    } else {
        s.parse()
            .map_err(|_| format!("{s:?}: a time is `now` or milliseconds since the epoch"))
    }
}

/// The one certificate in `certs` whose id starts with `prefix`.
fn find_cert<'a>(certs: &'a [Value], prefix: &str) -> Result<&'a Map, String> {
    let prefix = prefix.to_ascii_lowercase();
    let found: Vec<&Map> = certs
        .iter()
        .filter_map(|c| match c {
            Value::Map(m) if m.text("id").is_some_and(|id| id.starts_with(&prefix)) => Some(m),
            _ => None,
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(format!("no certificate {prefix}… in this database")),
        _ => Err(format!(
            "{prefix}… matches {} certificates; give more of the id",
            found.len()
        )),
    }
}

/// A keep list sent as concatenated 32-byte ids.
fn ids(bytes: &[u8]) -> Vec<Digest> {
    bytes
        .as_chunks::<32>()
        .0
        .iter()
        .map(|c| Digest(*c))
        .collect()
}

/// How `certs` shows the state of a certificate: voided (itself, or through one above it
/// in its chain), expired, or the days left.
fn certificate_state(
    voided: bool,
    voided_through: Option<&str>,
    not_after: u64,
    now: u64,
) -> String {
    if voided {
        "voided".to_owned()
    } else if let Some(ancestor) = voided_through {
        format!("voided through {}", short(ancestor, 8))
    } else if not_after <= now {
        "expired".to_owned()
    } else {
        format!("{} days left", (not_after - now) / (24 * 3600 * 1000))
    }
}

fn hostname() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn print_entry(e: &Map) {
    let path = e.text("path").unwrap_or("?");
    let signer = short(e.text("signer").unwrap_or("?"), 8);
    let id = short(e.text("id").unwrap_or("?"), 16);
    let subspace = e
        .text("subspace")
        .map(|s| &s[..8.min(s.len())])
        .unwrap_or("?");
    if e.flag("deleted") == Some(true) {
        println!(
            "{path}\t(deleted)\tsubspace {subspace} · signer {signer} · ts {} · id {id}",
            e.uint("ts").unwrap_or(0)
        );
    } else {
        let value = e
            .bytes("value")
            .map(|v| match sameroot_seal::sealed_key_id(v) {
                // Sealed by an application (e.g. the MCP memory): shown, not dumped.
                Some(kid) => format!("[sealed · key {kid} · {} bytes]", v.len()),
                None => String::from_utf8_lossy(v).into_owned(),
            })
            .unwrap_or_default();
        println!(
            "{path}\t{value}\tsubspace {subspace} · signer {signer} · ts {} · id {id}",
            e.uint("ts").unwrap_or(0)
        );
    }
}

/// The lines that `sameroot prove` prints for a verdict: the entry, the root, one line
/// for each check, the failures, and the value only when every check passes.
fn prove_report(
    verdict: &ReadVerdict,
    read_proof: &ReadProof,
    root_given: bool,
    proof_size: usize,
) -> Vec<String> {
    let header = &verdict.entry.header;
    let hex_or_unknown = |text: Option<String>| text.unwrap_or_else(|| "?".to_owned());
    let subspace = match header.subspace {
        Subspace::Owner(key) => key.to_hex(),
        Subspace::Shared => "shared".to_owned(),
    };
    let chain = if verdict.certificates.is_empty() {
        "no certificates: the signer is the chain root".to_owned()
    } else {
        verdict
            .certificates
            .iter()
            .map(|c| {
                c.cert
                    .name
                    .clone()
                    .unwrap_or_else(|| short(&c.cert.subject.to_hex(), 16).to_owned())
            })
            .collect::<Vec<_>>()
            .join(" <- ")
    };
    let mut lines = vec![
        format!("key       {} · subspace {subspace}", header.path.display()),
        format!("record    {}", verdict.record_id.to_hex()),
        format!("signer    {} · ts {}", header.signer.to_hex(), header.ts),
        format!(
            "database  {}",
            hex_or_unknown(verdict.database.map(|d| d.to_hex()))
        ),
        format!(
            "owner     {}",
            hex_or_unknown(verdict.owner.map(|k| k.to_hex()))
        ),
        format!(
            "chain     {chain}{}",
            if verdict.delegated_by_owner() {
                " · delegated by the owner"
            } else {
                ""
            }
        ),
        format!(
            "root      {} ({})",
            verdict.root.to_hex(),
            if root_given {
                "given with --root"
            } else {
                "the node's root"
            }
        ),
    ];
    if verdict.root != read_proof.root {
        lines.push(format!(
            "          the node's root differs: {}",
            read_proof.root.to_hex()
        ));
    }
    lines.push(format!(
        "proof     {proof_size} bytes · the node holds {} records",
        read_proof.count
    ));
    let checks = &verdict.checks;
    for (name, passed) in [
        ("genesis", checks.genesis),
        ("certificates", checks.certificates),
        ("rules", checks.rules),
        ("entry signature", checks.entry_signature),
        ("record id", checks.record_id),
        ("value", checks.value),
        ("key", checks.key),
        ("inclusion", checks.inclusion),
    ] {
        lines.push(format!(
            "check     {name:<16} {}",
            if passed { "ok" } else { "FAILED" }
        ));
    }
    lines.extend(verdict.failures.iter().map(|f| format!("failure   {f}")));
    lines.push(format!(
        "verified  {}",
        if verdict.verified() { "yes" } else { "no" }
    ));
    if verdict.verified()
        && let Some(value) = &verdict.value
    {
        lines.push(format!(
            "value     {}",
            match sameroot_seal::sealed_key_id(value) {
                Some(key_id) => format!("[sealed · key {key_id} · {} bytes]", value.len()),
                None => String::from_utf8_lossy(value).into_owned(),
            }
        ));
    }
    lines
}

/// The problems that the node reports for a database in `status`, one line each: the
/// reason it cannot write, and values whose blob has another size than their record
/// states.
fn database_problems(database: &Map) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(write_error) = database.text("writeError") {
        problems.push(format!("write error: {write_error}"));
    }
    match database.uint("valuesWrongSize") {
        Some(count) if count > 0 => problems.push(format!(
            "values of the wrong size: {count} (their blobs do not match their records)"
        )),
        _ => {}
    }
    problems
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut args = args;
    let db = match args.iter().position(|a| a == "--db") {
        Some(i) if i + 1 < args.len() => {
            let v = args.remove(i + 1);
            args.remove(i);
            Some(v)
        }
        _ => None,
    };
    let with_db = |mut m: Map| {
        if let Some(d) = &db {
            m.insert("db", Value::Text(d.clone()));
        }
        m
    };
    let flag = |args: &mut Vec<String>, name: &str| -> Option<String> {
        let i = args.iter().position(|a| a == name)?;
        if i + 1 >= args.len() {
            return None;
        }
        let v = args.remove(i + 1);
        args.remove(i);
        Some(v)
    };
    let shared = match args.iter().position(|a| a == "--shared") {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };
    let chosen_root = match flag(&mut args, "--root") {
        Some(text) => Some(
            Digest::from_hex(&text.to_ascii_lowercase()).ok_or("--root must be 64 hex digits")?,
        ),
        None => None,
    };
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if shared
        && !matches!(
            a.first().copied(),
            Some("put" | "get" | "del" | "list" | "prove")
        )
    {
        return Err("--shared works only with put, get, del, list and prove".into());
    }
    if chosen_root.is_some() && a.first().copied() != Some("prove") {
        return Err("--root works only with prove".into());
    }
    if db.is_some() && a.starts_with(&["owner", "create-db"]) {
        return Err(
            "owner create-db: --db does not apply, the new database gets an id of its own".into(),
        );
    }
    match a.as_slice() {
        ["--version"] => println!("sameroot {}", sameroot_rpc::build_version()),
        ["status"] => {
            let r = rpc(request("status"))?;
            println!(
                "node      samerootd {}",
                r.text("version")
                    .unwrap_or("(version unknown: an older node)")
            );
            println!("device    {}", r.text("device").unwrap_or("?"));
            println!("endpoint  {}", r.text("endpoint").unwrap_or("?"));
            let relays: Vec<_> = r
                .list("relay")
                .unwrap_or(&[])
                .iter()
                .filter_map(|v| {
                    if let Value::Text(t) = v {
                        Some(t.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            println!(
                "relay     {}",
                if relays.is_empty() {
                    "-".to_owned()
                } else {
                    relays.join(", ")
                }
            );
            if r.flag("offline") == Some(true) {
                println!("offline   no peer connections (`sameroot offline off` to reconnect)");
            }
            for pending in r.list("pendingJoins").unwrap_or(&[]) {
                let Value::Map(pending) = pending else {
                    continue;
                };
                let last_read = match pending.uint("lastRead") {
                    Some(ms) => format!("{} s ago", now_ms().saturating_sub(ms) / 1000),
                    None => "not yet".to_owned(),
                };
                println!(
                    "joining   {} · looks for holders in the public DHT · last read {last_read}",
                    short(pending.text("db").unwrap_or("?"), 16)
                );
            }
            for d in r.list("databases").unwrap_or(&[]) {
                let Value::Map(d) = d else { continue };
                let peers = d.list("peers").map_or(0, <[Value]>::len);
                let missing = d.uint("valuesMissing").unwrap_or(0);
                println!(
                    "database  {} \"{}\" · {} records · state {} · {} peer session(s) · writes as {}{}{}",
                    short(d.text("id").unwrap_or("?"), 16),
                    d.text("name").unwrap_or(""),
                    d.uint("records").unwrap_or(0),
                    short(d.text("state").unwrap_or("?"), 16),
                    peers,
                    short(d.text("writesAs").unwrap_or("?"), 8),
                    if d.flag("delegated") == Some(true) {
                        " (delegated)"
                    } else {
                        ""
                    },
                    if missing > 0 {
                        format!(" · {missing} value(s) still arriving")
                    } else {
                        String::new()
                    }
                );
                if let Some(Value::Map(known)) = d.get("known") {
                    let by_source: Vec<String> = known
                        .iter()
                        .filter_map(|(source, count)| match count {
                            Value::Uint(n) => Some(format!("{source} {n}")),
                            _ => None,
                        })
                        .collect();
                    println!(
                        "          known: {} · public discovery {}",
                        by_source.join(", "),
                        if d.flag("public") == Some(true) {
                            "on"
                        } else {
                            "off"
                        }
                    );
                }
                if let Some(rules) = d.text("rules") {
                    println!("          rules: {rules}");
                }
                if let Some(root) = d.text("state") {
                    println!("          root: {root}");
                }
                for problem in database_problems(d) {
                    println!("          {problem}");
                }
                if d.uint("retired").is_some() {
                    println!("          retired: only its stub is kept");
                } else if let Some(next) = d.text("successor") {
                    println!(
                        "          succeeded by {}{} · read-only{}",
                        short(next, 16),
                        if d.flag("followed") == Some(true) {
                            ", followed"
                        } else {
                            " (not here yet)"
                        },
                        match d.uint("late") {
                            Some(n) if n > 0 => format!(" · {n} late write(s): `sameroot late`"),
                            _ => String::new(),
                        }
                    );
                }
            }
        }
        ["put", path, value] => {
            let mut m = with_db(request("put"));
            m.insert("path", Value::Text((*path).into()))
                .insert("value", Value::Bytes(value.as_bytes().to_vec()));
            if shared {
                m.insert("shared", Value::Bool(true));
            }
            let r = rpc(m)?;
            if let Some(Value::Map(e)) = r.get("entry") {
                println!(
                    "ok {} ts {}",
                    short(e.text("id").unwrap_or("?"), 16),
                    e.uint("ts").unwrap_or(0)
                );
            }
        }
        ["get", path, rest @ ..] => {
            let mut m = with_db(request("get"));
            m.insert("path", Value::Text((*path).into()));
            match (rest, shared) {
                ([], false) => {}
                ([], true) => {
                    m.insert("subspace", Value::Text("shared".into()));
                }
                (["--subspace", s], false) => {
                    m.insert("subspace", Value::Text((*s).into()));
                }
                _ => return Err("usage: sameroot get <path> [--subspace <hex>|--shared]".into()),
            }
            match rpc(m)?.get("entry") {
                Some(Value::Map(e)) => print_entry(e),
                _ => println!("(not found)"),
            }
        }
        ["prove", path, rest @ ..] => {
            let mut m = with_db(request("prove"));
            m.insert("path", Value::Text((*path).into()));
            let asked_subspace = match (rest, shared) {
                ([], false) => None,
                ([], true) => {
                    m.insert("subspace", Value::Text("shared".into()));
                    Some(Subspace::Shared)
                }
                (["--subspace", key], false) => {
                    m.insert("subspace", Value::Text((*key).into()));
                    Some(Subspace::Owner(
                        PublicKey::from_hex(key).ok_or("bad subspace")?,
                    ))
                }
                _ => {
                    return Err(
                        "usage: sameroot prove <path> [--subspace <hex>|--shared] [--root <hex>]"
                            .into(),
                    );
                }
            };
            let asked = AskedKey {
                database: db.as_deref().and_then(Digest::from_hex),
                subspace: asked_subspace,
                path: Path::parse(path).ok_or("bad path")?,
            };
            let answer = rpc(m)?;
            let Some(Value::Map(_)) = answer.get("entry") else {
                println!("(not found)");
                return Ok(());
            };
            let proof_bytes = answer
                .bytes("proof")
                .ok_or("the node sent an entry without a proof")?;
            let read_proof = ReadProof::decode(proof_bytes)
                .map_err(|e| format!("the node's proof does not decode: {e}"))?;
            let root = chosen_root.unwrap_or(read_proof.root);
            let verdict = verify_read(&read_proof, &root, &asked)
                .map_err(|e| format!("the node's entry does not decode: {e}"))?;
            for line in prove_report(
                &verdict,
                &read_proof,
                chosen_root.is_some(),
                proof_bytes.len(),
            ) {
                println!("{line}");
            }
            if !verdict.verified() {
                return Err("not verified: see the failed checks".into());
            }
        }
        ["negate", target] => {
            let mut m = with_db(request("negate"));
            m.insert("target", Value::Text((*target).into()));
            let r = rpc(m)?;
            if let Some(Value::Map(e)) = r.get("entry") {
                println!("negated by {}", short(e.text("id").unwrap_or("?"), 16));
            }
        }
        ["del", path] => {
            let mut m = with_db(request("del"));
            m.insert("path", Value::Text((*path).into()));
            if shared {
                m.insert("shared", Value::Bool(true));
            }
            rpc(m)?;
            println!("deleted");
        }
        ["list", rest @ ..] => {
            let mut m = with_db(request("list"));
            if rest.contains(&"--all") {
                m.insert("all", Value::Bool(true));
            } else if shared {
                m.insert("subspace", Value::Text("shared".into()));
            }
            if let Some(prefix) = rest.iter().find(|a| **a != "--all") {
                m.insert("prefix", Value::Text((*prefix).into()));
            }
            // A page at a time.
            let mut offset = 0;
            loop {
                let mut page = m.clone();
                page.insert("offset", Value::Uint(offset));
                let r = rpc(page)?;
                for e in r.list("entries").unwrap_or(&[]) {
                    if let Value::Map(e) = e {
                        print_entry(e);
                    }
                }
                match r.uint("next") {
                    Some(n) if n > offset => offset = n,
                    _ => break,
                }
            }
        }
        ["offline", rest @ ..] => {
            let mut m = request("offline");
            match rest {
                [] => {}
                ["on"] => {
                    m.insert("on", Value::Bool(true));
                }
                ["off"] => {
                    m.insert("on", Value::Bool(false));
                }
                _ => return Err("usage: sameroot offline [on|off]".into()),
            }
            let r = rpc(m)?;
            println!(
                "{}",
                if r.flag("offline") == Some(true) {
                    "offline: no peer connections; writes stay on this node"
                } else {
                    "online"
                }
            );
        }
        ["peers"] => {
            let r = rpc(with_db(request("peers")))?;
            for p in r.list("peers").unwrap_or(&[]) {
                let Value::Map(p) = p else { continue };
                let last = match p.uint("lastSession").unwrap_or(0) {
                    0 => "never".to_owned(),
                    ms => format!("{} s ago", now_ms().saturating_sub(ms) / 1000),
                };
                println!(
                    "{}  {:<8}  last session {last}",
                    short(p.text("endpoint").unwrap_or("?"), 16),
                    p.text("source").unwrap_or("?"),
                );
            }
        }
        ["invite"] => println!(
            "{}",
            rpc(with_db(request("invite")))?
                .text("invite")
                .unwrap_or("")
        ),
        ["invite", "--public"] => {
            let mut m = request("invite");
            m.insert("public", Value::Bool(true));
            let r = rpc(with_db(m))?;
            println!("{}", r.text("invite").unwrap_or(""));
            if r.flag("public") != Some(true) {
                eprintln!(
                    "note: public discovery is off for this database on this node; \
                     `sameroot discover public on` announces it"
                );
            }
        }
        ["join", "--cancel", pending] => {
            let mut m = request("join.cancel");
            m.insert("db", Value::Text((*pending).into()));
            let r = rpc(m)?;
            println!(
                "the join of {} is cancelled",
                short(r.text("db").unwrap_or("?"), 16)
            );
        }
        ["join", "--cancel", ..] => return Err("usage: sameroot join --cancel <db id>".into()),
        ["join", invite] => {
            let mut m = request("join");
            m.insert("invite", Value::Text((*invite).into()));
            let r = rpc(m)?;
            let db = short(r.text("db").unwrap_or("?"), 16);
            if r.flag("pending") == Some(true) {
                println!(
                    "joining {db} through the holders in the public DHT — check `sameroot status`"
                );
            } else {
                println!("joining {db} — check `sameroot status`");
            }
        }
        ["discover", "public", rest @ ..] => {
            let mut m = request("discover");
            match rest {
                [] => {}
                ["on"] => {
                    m.insert("public", Value::Bool(true));
                }
                ["off"] => {
                    m.insert("public", Value::Bool(false));
                }
                _ => return Err("usage: sameroot discover public [on|off]".into()),
            }
            let r = rpc(with_db(m))?;
            println!(
                "public discovery of {}: {}",
                short(r.text("db").unwrap_or("?"), 16),
                if r.flag("public") == Some(true) {
                    "on"
                } else {
                    "off"
                }
            );
        }
        ["cert", "add", cert] => {
            let mut m = request("cert.add");
            m.insert(
                "cert",
                Value::Bytes(unhex(cert.trim()).ok_or("certificate must be hex")?),
            );
            let r = rpc(m)?;
            println!(
                "installed for {}{}",
                short(r.text("db").unwrap_or("?"), 16),
                if r.flag("forThisNode") == Some(true) {
                    " — this node now writes under it"
                } else {
                    " — it is for another device, so this node still has no new right to \
                     write. Run `cert add` on the machine whose `device` line in `sameroot \
                     status` is the key that the owner delegated"
                }
            );
        }
        ["certs"] => {
            let r = rpc(with_db(request("certs")))?;
            let now = now_ms();
            for c in r.list("certs").unwrap_or(&[]) {
                let Value::Map(c) = c else { continue };
                let not_after = c.uint("notAfter").unwrap_or(0);
                println!(
                    "{}  {}  subject {} · issuer {}{} · {}",
                    short(c.text("id").unwrap_or("?"), 16),
                    c.text("name").unwrap_or("-"),
                    short(c.text("subject").unwrap_or("?"), 8),
                    short(c.text("issuer").unwrap_or("?"), 8),
                    c.text("parent")
                        .map(|p| format!(" · under {}", short(p, 8)))
                        .unwrap_or_default(),
                    certificate_state(
                        c.flag("voided") == Some(true),
                        c.text("voidedThrough"),
                        not_after,
                        now
                    )
                );
            }
        }
        ["void", cert, ..] => {
            let cert = cert.to_string();
            let keep_before = flag(&mut args, "--keep-before")
                .map(|t| parse_time(&t))
                .transpose()?
                .unwrap_or_else(now_ms);
            let before = flag(&mut args, "--before")
                .map(|t| parse_time(&t))
                .transpose()?;
            let total = args.iter().any(|a| a == "--total");
            let as_owner = args.iter().any(|a| a == "--owner");
            let yes = args.iter().any(|a| a == "--yes");
            if total && before.is_some() {
                return Err("--total drops everything; --before can't apply".into());
            }
            let certs = rpc(with_db(request("certs")))?;
            let c = find_cert(certs.list("certs").unwrap_or(&[]), &cert)?;
            let id = c.text("id").ok_or("certificate without id")?.to_owned();
            let mut m = with_db(request("void.plan"));
            m.insert("cert", Value::Text(id.clone()))
                .insert("keepBefore", Value::Uint(keep_before));
            let plan = rpc(m)?;
            let keep = if total {
                Vec::new()
            } else {
                ids(plan.bytes("keep").unwrap_or(&[]))
            };
            let dropped = plan.list("dropped").unwrap_or(&[]);
            println!(
                "void of {} ({}), signed by {}",
                short(&id, 16),
                c.text("name").unwrap_or("-"),
                if as_owner { "the owner" } else { "this node" }
            );
            if total {
                println!(
                    "total: every entry under it loses its effect ({} entries)",
                    ids(plan.bytes("keep").unwrap_or(&[])).len() + dropped.len()
                );
            } else {
                println!("keep {} entries seen before {keep_before}", keep.len());
                println!("drop {} entries:", dropped.len());
                for d in dropped.iter().take(20) {
                    let Value::Map(d) = d else { continue };
                    println!(
                        "  {}  {}  ts {}",
                        short(d.text("id").unwrap_or("?"), 16),
                        d.text("path").unwrap_or("?"),
                        d.uint("ts").unwrap_or(0)
                    );
                }
                if dropped.len() > 20 {
                    println!("  … and {} more", dropped.len() - 20);
                }
                if let Some(b) = before {
                    println!("entries dated from {b} on stay valid");
                }
            }
            if !yes {
                println!("(plan only: add --yes to sign and send it)");
                return Ok(());
            }
            let r = if as_owner {
                let owner = owner_key()?;
                let db = Digest::from_hex(plan.text("db").ok_or("plan without db")?)
                    .ok_or("bad db id")?;
                let target = Digest::from_hex(&id).ok_or("bad cert id")?;
                let mut void = Void::of_cert(db, target, owner.public());
                if !total {
                    void.keep = Some(Keep {
                        root: Trie::build(keep.iter().map(|d| (Kind::Entry, *d))).root(),
                        count: keep.len() as u64,
                    });
                    void.before = before;
                }
                let mut m = request("void.add");
                m.insert("void", Value::Bytes(void.sign(&owner).encode()));
                if !total {
                    m.insert(
                        "keep",
                        Value::Bytes(keep.iter().flat_map(|d| d.0).collect()),
                    );
                }
                rpc(m)?
            } else {
                let mut m = with_db(request("void.sign"));
                m.insert("cert", Value::Text(id))
                    .insert("keepBefore", Value::Uint(keep_before))
                    .insert("total", Value::Bool(total));
                if let Some(b) = before {
                    m.insert("before", Value::Uint(b));
                }
                rpc(m)?
            };
            println!("void {} sent", short(r.text("id").unwrap_or("?"), 16));
        }
        ["late", rest @ ..] => {
            if rest.contains(&"--resubmit") {
                let r = rpc(with_db(request("late.resubmit")))?;
                println!(
                    "{} written anew in the successor, {} skipped (newer there, or a negation)",
                    r.uint("written").unwrap_or(0),
                    r.uint("skipped").unwrap_or(0)
                );
                for refused in r.list("refused").unwrap_or(&[]) {
                    if let Value::Text(refused) = refused {
                        println!("refused, still late: {refused}");
                    }
                }
                return Ok(());
            }
            let r = rpc(with_db(request("late")))?;
            let entries = r.list("entries").unwrap_or(&[]);
            println!(
                "{} late entr{} in {}",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                short(r.text("db").unwrap_or("?"), 16)
            );
            for e in entries {
                let Value::Map(e) = e else { continue };
                println!(
                    "  {}  {} {}  ts {}{}{}",
                    short(e.text("id").unwrap_or("?"), 16),
                    e.text("op").unwrap_or("?"),
                    e.text("path").unwrap_or("?"),
                    e.uint("ts").unwrap_or(0),
                    match (e.flag("own"), e.text("agent")) {
                        (Some(true), Some(a)) => format!(" · mine (agent {a})"),
                        (Some(true), None) => " · mine".to_owned(),
                        _ => String::new(),
                    },
                    if e.flag("done") == Some(true) {
                        " · done"
                    } else {
                        ""
                    }
                );
            }
        }
        ["gc", db, rest @ ..] => {
            let mut m = request("gc");
            m.insert("db", Value::Text((*db).into()));
            if rest.contains(&"--force") {
                m.insert("force", Value::Bool(true));
            }
            let r = rpc(m)?;
            println!(
                "collected: {} records deleted; the stub points to {}",
                r.uint("removed").unwrap_or(0),
                short(r.text("successor").unwrap_or("?"), 16)
            );
        }
        ["owner", "succeed", rest @ ..] => {
            let yes = rest.contains(&"--yes");
            let renew_until = flag(&mut args, "--days")
                .map(|d| d.parse::<u64>())
                .transpose()
                .map_err(|_| "--days must be a number")?
                .map(|d| now_ms().saturating_add(d.saturating_mul(24 * 3600 * 1000)));
            let owner = owner_key()?;
            let cut = rpc(with_db(request("succession.cut")))?;
            let parent = SignedGenesis::decode(cut.bytes("genesis").ok_or("no genesis")?)
                .map_err(|e| e.to_string())?;
            let digest = |b: Option<&[u8]>| -> Result<Digest, String> {
                Ok(Digest(
                    b.ok_or("missing digest")?
                        .try_into()
                        .map_err(|_| "bad digest")?,
                ))
            };
            let state: Vec<Carried> = cut
                .list("state")
                .unwrap_or(&[])
                .iter()
                .map(|v| {
                    let Value::Map(m) = v else {
                        return Err("bad state".to_owned());
                    };
                    let path = Path(
                        m.list("path")
                            .ok_or("no path")?
                            .iter()
                            .map(|c| match c {
                                Value::Bytes(b) => Ok(b.clone()),
                                _ => Err("bad path".to_owned()),
                            })
                            .collect::<Result<_, _>>()?,
                    );
                    Ok(Carried {
                        path,
                        value_hash: digest(m.bytes("hash"))?,
                        value_size: m.uint("size").ok_or("no size")?,
                        exp: m.uint("exp"),
                    })
                })
                .collect::<Result<_, _>>()?;
            let devices: Vec<SignedCert> = cut
                .list("devices")
                .unwrap_or(&[])
                .iter()
                .filter_map(|v| match v {
                    Value::Bytes(b) => SignedCert::decode(b).ok(),
                    _ => None,
                })
                .collect();
            let plan = succession::rewrite_renewing(
                &parent,
                &owner,
                &Cut {
                    root: digest(cut.bytes("cutRoot"))?,
                    count: cut.uint("cutCount").unwrap_or(0),
                    as_of: cut.uint("asOf").unwrap_or(0),
                },
                &state,
                &devices,
                None,
                now_ms(),
                renew_until,
            )
            .map_err(|e| e.to_string())?;
            let child = plan.genesis.id();
            println!(
                "succession of {} \"{}\"",
                short(&parent.id().to_hex(), 16),
                parent.genesis.name
            );
            println!(
                "cut: {} records, ledger root {}",
                cut.uint("cutCount").unwrap_or(0),
                short(&hex(cut.bytes("cutRoot").unwrap_or(&[])), 16)
            );
            println!(
                "carry {} value(s) of the owner's subspace, signed anew by the owner",
                plan.entries.len() - plan.certs.len()
            );
            match cut.uint("otherKeys").unwrap_or(0) {
                0 => {}
                n => println!(
                    "not carried: {n} key(s) in other subspaces (rewrite carries only the owner's)"
                ),
            }
            println!("devices carried over ({}):", plan.certs.len());
            let now = now_ms();
            for c in &plan.certs {
                println!(
                    "  {} {} · {} days",
                    short(&c.cert.subject.to_hex(), 8),
                    c.cert.name.as_deref().unwrap_or("-"),
                    c.cert.not_after.saturating_sub(now) / (24 * 3600 * 1000)
                );
            }
            println!("successor {}", child.to_hex());
            println!(
                "before you publish: bring every device online and make sure that `sameroot \
                 status` shows the same root on all of them. A write that a device made offline \
                 and did not send yet is not carried, and `sameroot late` does not list it on \
                 that device"
            );
            if !yes {
                println!("(plan only: add --yes to publish it)");
                return Ok(());
            }
            let status = rpc(request("status"))?;
            let device = status.text("device").unwrap_or("");
            let mut m = request("db.add");
            m.insert("genesis", Value::Bytes(plan.genesis.encode()));
            if let Some(c) = plan
                .certs
                .iter()
                .find(|c| c.cert.subject.to_hex() == device)
            {
                m.insert("cert", Value::Bytes(c.encode()));
            }
            rpc(m)?;
            // The grants first, in the same call as their values, so the values are
            // never left without the entries that keep them; the forward last, so no
            // node follows a successor still being filled.
            let (state, grants) = plan.entries.split_at(plan.entries.len() - plan.certs.len());
            if !grants.is_empty() {
                let mut m = request("entries.add");
                m.insert(
                    "entries",
                    Value::Array(grants.iter().map(|e| Value::Bytes(e.encode())).collect()),
                )
                .insert(
                    "values",
                    Value::Array(plan.values.iter().cloned().map(Value::Bytes).collect()),
                );
                rpc(m)?;
            }
            for chunk in state.chunks(500) {
                let mut m = request("entries.add");
                m.insert(
                    "entries",
                    Value::Array(chunk.iter().map(|e| Value::Bytes(e.encode())).collect()),
                );
                rpc(m)?;
            }
            let mut m = request("forward.add");
            m.insert("forward", Value::Bytes(plan.forward.encode()));
            rpc(m)?;
            println!(
                "published: {} follows {}; nodes follow on their own, and the old database \
                 takes no more writes.\nAfter the grace period: sameroot gc {}",
                short(&child.to_hex(), 16),
                short(&parent.id().to_hex(), 16),
                parent.id().to_hex()
            );
        }
        ["owner", "init"] => {
            let dir = owner_home();
            let path = dir.join("owner.key");
            if path.exists() {
                return Err(format!("{} already exists", path.display()));
            }
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            let key = SecretKey::generate();
            // Owner-only from the start, never over an existing key, synced.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            std::io::Write::write_all(&mut f, &key.seed()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            println!(
                "owner {}\nkey in {} — back it up; it is the identity of your data",
                key.public().to_hex(),
                path.display()
            );
        }
        ["owner", "create-db", name, options @ ..] => {
            if name.starts_with('-') {
                return Err(format!(
                    "owner create-db: the database name comes first and cannot start \
                     with -, not {name}"
                ));
            }
            let name = name.to_string();
            let CreateDbOptions {
                max_value,
                access,
                validity,
                void_work,
                has_own_rules,
                rule,
                negate,
            } = create_db_options(options)?;
            let owner = owner_key()?;
            let status = rpc(request("status"))?;
            let device = PublicKey::from_hex(
                status
                    .text("device")
                    .ok_or("node did not report its device key")?,
            )
            .ok_or("bad device key")?;
            let mut genesis = Genesis::new(&name, owner.public(), access, now_ms());
            genesis.contract.validity = validity;
            genesis.limits.void_work = void_work;
            genesis.contract.resolution = Resolution { rule, negate };
            if let Some(m) = max_value {
                genesis.limits.max_value = m;
            }
            if has_own_rules {
                check_owner_writes_free(&genesis)?;
            }
            if let Some(warning) = dear_price_warning(&genesis) {
                eprintln!("{warning}");
            }
            let genesis = genesis.sign(&owner);
            let db = genesis.id();
            let cert = device_cert(&owner, db, device, 365, hostname());
            let mut m = request("db.add");
            m.insert("genesis", Value::Bytes(genesis.encode()))
                .insert("cert", Value::Bytes(cert.encode()));
            rpc(m)?;
            println!(
                "database {}\nowner {}\nrules {} · {} · negate {}{}\nthis node ({}) is delegated: \
                 it writes in the owner's subspace where the rules allow it",
                db.to_hex(),
                owner.public().to_hex(),
                sameroot_core::logic::presets::describe(&genesis.genesis.contract.access),
                rule.name(),
                negate.name(),
                sameroot_core::logic::presets::describe_validity(
                    &genesis.genesis.contract.validity
                )
                .map(|text| format!(" · {text}"))
                .unwrap_or_default(),
                &device.to_hex()[..8]
            );
        }
        ["owner", "delegate", db, device, ..] => {
            let (db, device) = (db.to_string(), device.to_string());
            let days = flag(&mut args, "--days")
                .map(|d| d.parse::<u64>())
                .transpose()
                .map_err(|_| "--days must be a number")?
                .unwrap_or(365);
            let name = flag(&mut args, "--name");
            let owner = owner_key()?;
            let db = Digest(
                unhex(&db)
                    .ok_or("database id must be hex")?
                    .try_into()
                    .map_err(|_| "database id must be 32 bytes")?,
            );
            let device =
                PublicKey::from_hex(&device).ok_or("device key must be 64 hex characters")?;
            println!(
                "{}",
                hex(&device_cert(&owner, db, device, days, name).encode())
            );
        }
        _ => return Err(USAGE.to_owned()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The keys of `--writers`: a comma list of at least one public key in hex, each
/// once.
fn parse_writers(list: &str) -> Result<Vec<PublicKey>, String> {
    let keys = list
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(|k| PublicKey::from_hex(k).ok_or_else(|| format!("--writers: bad key {k}")))
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err("--writers: give at least one key".into());
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(repeated) = keys.iter().find(|k| !seen.insert(k.0)) {
        return Err(format!(
            "--writers: key {} is given twice",
            repeated.to_hex()
        ));
    }
    Ok(keys)
}

/// The options of `owner create-db` that take a value.
const CREATE_DB_VALUE_OPTIONS: [&str; 8] = [
    "--max-value",
    "--access",
    "--writers",
    "--resolution",
    "--negate",
    "--price",
    "--price-above",
    "--rules",
];

/// What the options of `owner create-db` choose.
struct CreateDbOptions {
    max_value: Option<u64>,
    access: Value,
    validity: Value,
    void_work: Option<u64>,
    has_own_rules: bool,
    rule: Rule,
    negate: NegateRight,
}

/// Reads the arguments of `owner create-db` after the name. Each one must be an
/// option of [`CREATE_DB_VALUE_OPTIONS`] with its value, or `--put-only`, at most
/// once: an unknown argument, `--option=value`, or an option with no value is an
/// error, so that a typo cannot make a database with other rules.
fn create_db_options(args: &[&str]) -> Result<CreateDbOptions, String> {
    use sameroot_core::logic::presets;
    let mut values: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    let mut put_only = false;
    let mut remaining = args.iter().copied();
    while let Some(arg) = remaining.next() {
        if arg == "--put-only" {
            if put_only {
                return Err("owner create-db: --put-only is given twice".into());
            }
            put_only = true;
            continue;
        }
        if let Some((option, _)) = arg.split_once('=')
            && option.starts_with("--")
        {
            return Err(format!(
                "owner create-db: write {option} VALUE, not {option}=VALUE"
            ));
        }
        if !CREATE_DB_VALUE_OPTIONS.contains(&arg) {
            return Err(format!("owner create-db: unknown argument {arg}"));
        }
        let value = remaining
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| format!("owner create-db: {arg} needs a value"))?;
        if values.insert(arg, value).is_some() {
            return Err(format!("owner create-db: {arg} is given twice"));
        }
    }
    let max_value = values
        .get("--max-value")
        .map(|bytes| bytes.parse::<u64>())
        .transpose()
        .map_err(|_| "--max-value must be a number of bytes")?;
    let writers = values
        .get("--writers")
        .map(|list| parse_writers(list))
        .transpose()?
        .unwrap_or_default();
    let access_name = values.get("--access").copied().unwrap_or("own-subspace");
    let is_open_project = access_name == "open-project";
    if is_open_project && put_only {
        return Err(
            "--put-only refuses negations, so nobody could cancel a record of an open project: \
             leave it out"
                .into(),
        );
    }
    let (access, validity, void_work) = match values.get("--rules") {
        Some(file) => {
            let replaced = ["--access", "--writers", "--price", "--price-above"]
                .into_iter()
                .find(|option| values.contains_key(option))
                .or(put_only.then_some("--put-only"));
            if let Some(option) = replaced {
                return Err(format!("--rules replaces {option}: give only one of them"));
            }
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            programs_from_json(&text).map_err(|e| format!("{file}: {e}"))?
        }
        None => {
            let default_price = is_open_project.then_some("20");
            let price = price_option(
                values.get("--price").copied().or(default_price),
                values.get("--price-above").copied(),
            )?;
            (
                access_program(access_name, &writers, put_only)?,
                price.map_or_else(presets::always, presets::priced),
                price.map(|price| price.bits),
            )
        }
    };
    let rule = match values.get("--resolution") {
        Some(name) => {
            Rule::from_name(name).ok_or("--resolution must be lww, earliest or collection")?
        }
        None => Rule::Lww,
    };
    let negate = match values.get("--negate") {
        Some(name) => {
            NegateRight::from_name(name).ok_or("--negate must be author, owner or both")?
        }
        None if is_open_project => NegateRight::Both,
        None => NegateRight::Author,
    };
    Ok(CreateDbOptions {
        max_value,
        access,
        validity,
        void_work,
        has_own_rules: values.contains_key("--rules"),
        rule,
        negate,
    })
}

/// The price of `--price BITS` and `--price-above BYTES:BITS`; none without them.
fn price_option(
    bits: Option<&str>,
    above: Option<&str>,
) -> Result<Option<sameroot_core::logic::presets::Price>, String> {
    let parse_bits = |text: &str| {
        text.parse::<u64>()
            .ok()
            .filter(|bits| (1..=64).contains(bits))
            .ok_or_else(|| format!("a price is a number of bits from 1 to 64, not {text}"))
    };
    let Some(bits) = bits else {
        return match above {
            None => Ok(None),
            Some(_) => Err("--price-above needs --price".into()),
        };
    };
    let bits = parse_bits(bits)?;
    let above = above
        .map(|text| {
            let (bytes, bits_above) = text
                .split_once(':')
                .ok_or("--price-above is BYTES:BITS, for example 4096:24")?;
            let bytes = bytes
                .parse::<u64>()
                .map_err(|_| "--price-above: BYTES must be a number")?;
            Ok::<_, String>((bytes, parse_bits(bits_above)?))
        })
        .transpose()?;
    if let Some((_, bits_above)) = above
        && bits_above <= bits
    {
        return Err("--price-above must ask for more bits than --price".into());
    }
    Ok(Some(sameroot_core::logic::presets::Price { bits, above }))
}

/// The `access` and `validity` programs and the price of a void, `voidWork`, of a JSON
/// object with these fields; the last two may be absent. Strings are text, `{"bytes": "<hex>"}` is a byte string such
/// as a key, and an object with one other field calls that operator of Logic 1.
fn programs_from_json(text: &str) -> Result<(Value, Value, Option<u64>), String> {
    use serde_json::Value as Json;
    fn program(json: &Json) -> Result<Value, String> {
        Ok(match json {
            Json::Bool(b) => Value::Bool(*b),
            Json::Number(n) => Value::Uint(
                n.as_u64()
                    .ok_or_else(|| format!("{n}: only whole numbers from 0"))?,
            ),
            Json::String(s) => Value::Text(s.clone()),
            Json::Array(items) => {
                Value::Array(items.iter().map(program).collect::<Result<_, _>>()?)
            }
            Json::Object(fields) => {
                let mut fields = fields.iter();
                let (Some((name, argument)), None) = (fields.next(), fields.next()) else {
                    return Err("an operator call is an object with one field".into());
                };
                if name == "bytes" {
                    let bytes = argument
                        .as_str()
                        .and_then(unhex)
                        .ok_or("\"bytes\" takes a hex string")?;
                    return Ok(Value::Bytes(bytes));
                }
                let mut call = Map::new();
                call.insert(name, program(argument)?);
                Value::Map(call)
            }
            Json::Null => return Err("null is not a value of the rules language".into()),
        })
    }
    let json: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let fields = json
        .as_object()
        .ok_or("the file must be an object with \"access\" and \"validity\"")?;
    if let Some(unknown) = fields
        .keys()
        .find(|k| !matches!(&***k, "access" | "validity" | "voidWork"))
    {
        return Err(format!(
            "unknown field {unknown}: use access, validity and voidWork"
        ));
    }
    let checked = |name: &str, json: &Json| {
        let program = program(json).map_err(|e| format!("{name}: {e}"))?;
        sameroot_core::logic::check_program(&program).map_err(|e| format!("{name}: {e}"))?;
        if let Some(variable) = unknown_variable(&program) {
            return Err(format!(
                "{name}: no entry has the variable {variable}: use one of {}",
                sameroot_core::verify::ENTRY_INPUT_NAMES.join(", ")
            ));
        }
        Ok::<_, String>(program)
    };
    let access = checked(
        "access",
        fields.get("access").ok_or("\"access\" is missing")?,
    )?;
    let validity = match fields.get("validity") {
        Some(json) => checked("validity", json)?,
        None => sameroot_core::logic::presets::always(),
    };
    let void_work = fields
        .get("voidWork")
        .map(|bits| {
            bits.as_u64()
                .filter(|bits| (1..=64).contains(bits))
                .ok_or("voidWork: a price is a number of bits from 1 to 64")
        })
        .transpose()?;
    Ok((access, validity, void_work))
}

/// Refuses rules of a file under which the owner cannot write their own subspace
/// without work: the owner's tool signs the records of a succession, and it does none.
fn check_owner_writes_free(genesis: &Genesis) -> Result<(), String> {
    let owner = genesis.owner;
    let let_the_owner_write = "let the owner write free, for example with {\"==\": [{\"var\": \
                               \"chainRoot\"}, {\"var\": \"owner\"}]}";
    for path in [
        ["notes", "sample"],
        [sameroot_core::succession::GRANTS, "sample"],
    ] {
        for value_size in [1, genesis.limits.max_value] {
            let sample = sameroot_core::Header {
                db: Digest::ZERO,
                subspace: Subspace::Owner(owner),
                path: Path::from_strs(path),
                op: Op::Put,
                ts: genesis.created_at,
                exp: None,
                value_size,
                value_hash: Digest::ZERO,
                target: None,
                signer: owner,
                cert: None,
                work: 0,
            };
            let write = format!("{} with {value_size} bytes", path.join("/"));
            match sameroot_core::required_work(genesis, &sample, &owner) {
                Some(0) => {}
                Some(bits) => {
                    return Err(format!(
                        "these rules ask the owner for {bits} bits of work to write {write}, so \
                         a succession would fail: {let_the_owner_write}"
                    ));
                }
                None => {
                    return Err(format!(
                        "these rules refuse the owner's own write of {write}, so a succession \
                         would fail: {let_the_owner_write}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The most work that a node does for a write unless `SAMEROOT_MAX_WORK` is set.
const DEFAULT_MAX_WORK: u32 = 26;

/// A warning when nodes with the default settings refuse to pay for a stranger's
/// smallest record.
fn dear_price_warning(genesis: &Genesis) -> Option<String> {
    let bits = genesis.limits.void_work?;
    (bits > u64::from(DEFAULT_MAX_WORK)).then(|| {
        format!(
            "warning: {bits} bits is above the {DEFAULT_MAX_WORK} bits that a node does by \
             default, so strangers must set SAMEROOT_MAX_WORK={bits} to write"
        )
    })
}

/// The first variable of a program that no entry has: a typing error, which would refuse
/// every record.
fn unknown_variable(program: &Value) -> Option<String> {
    match program {
        Value::Array(items) => items.iter().find_map(unknown_variable),
        Value::Map(call) => call.iter().find_map(|(operator, arguments)| {
            let name = match arguments {
                Value::Array(items) => items.first(),
                single => Some(single),
            };
            match (operator, name) {
                ("var", Some(Value::Text(name)))
                    if !sameroot_core::verify::ENTRY_INPUT_NAMES.contains(&name.as_str()) =>
                {
                    Some(name.clone())
                }
                _ => unknown_variable(arguments),
            }
        }),
        _ => None,
    }
}

/// The `access` program of `--access`, with `--writers` for the two allowlists and
/// `--put-only` to refuse deletions and negations.
fn access_program(name: &str, writers: &[PublicKey], put_only: bool) -> Result<Value, String> {
    use sameroot_core::logic::presets;
    let needs_writers = matches!(name, "writers" | "shared-writers");
    if needs_writers && writers.is_empty() {
        return Err(format!("--access {name} needs --writers HEX,HEX"));
    }
    if !needs_writers && !writers.is_empty() {
        return Err(format!("--writers has no effect with --access {name}"));
    }
    let program = match name {
        "own-subspace" => presets::own_subspace(),
        "owner-only" => presets::owner_only(),
        "writers" => presets::allowlist(writers),
        "public-shared" => presets::public_shared(),
        "shared-writers" => presets::shared_allowlist(writers),
        "namespace-per-writer" => presets::namespace_per_writer(),
        "open-project" => presets::open_project(),
        other => {
            return Err(format!(
                "unknown --access {other}: use own-subspace, owner-only, writers, \
                 public-shared, shared-writers, namespace-per-writer or open-project"
            ));
        }
    };
    Ok(if put_only {
        presets::put_only(program)
    } else {
        program
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sameroot_core::logic::presets::describe;

    #[test]
    fn each_access_name_gives_its_rule() {
        let writers = [PublicKey([3; 32])];
        for name in [
            "own-subspace",
            "owner-only",
            "public-shared",
            "namespace-per-writer",
            "open-project",
        ] {
            assert_eq!(describe(&access_program(name, &[], false).unwrap()), name);
        }
        assert_eq!(
            describe(&access_program("writers", &writers, false).unwrap()),
            "writers (1)"
        );
        assert_eq!(
            describe(&access_program("shared-writers", &writers, true).unwrap()),
            "shared-writers (1) · put-only"
        );
    }

    #[test]
    fn a_wrong_access_choice_is_refused() {
        assert!(access_program("writers", &[], false).is_err());
        assert!(access_program("owner-only", &[PublicKey([3; 32])], false).is_err());
        assert!(access_program("anyone", &[], false).is_err());
        assert!(parse_writers("zz").is_err());
        assert_eq!(parse_writers(&"ab".repeat(32)).unwrap().len(), 1);
    }

    #[test]
    fn a_price_and_the_open_project_defaults_are_read() {
        use sameroot_core::logic::presets::describe_validity;
        let price_of =
            |args: &[&str]| describe_validity(&create_db_options(args).unwrap().validity);
        assert_eq!(price_of(&[]), None);
        assert_eq!(
            price_of(&["--price", "18", "--price-above", "4096:22"]).unwrap(),
            "price 18 bits, 22 above 4096 bytes"
        );
        let open = create_db_options(&["--access", "open-project"]).unwrap();
        assert_eq!(describe_validity(&open.validity).unwrap(), "price 20 bits");
        assert_eq!(open.negate.name(), "both");
        assert_eq!(
            price_of(&["--access", "open-project", "--price", "22"]).unwrap(),
            "price 22 bits"
        );
    }

    #[test]
    fn rules_are_read_from_json() {
        use sameroot_core::logic::presets;
        let writer = PublicKey([0xab; 32]);
        let text = format!(
            r#"{{ "access": {{ "in": [{{ "var": ["chainRoot"] }}, [{{ "bytes": "{}" }}]] }},
                 "validity": {{ "or": [
                    {{ "==": [{{ "var": ["chainRoot"] }}, {{ "var": ["owner"] }}] }},
                    {{ ">=": [{{ "var": ["work"] }}, 20] }}] }} }}"#,
            writer.to_hex()
        );
        let (access, validity, void_work) = programs_from_json(&text).unwrap();
        assert_eq!(void_work, None);
        assert_eq!(access, presets::allowlist(&[writer]));
        assert_eq!(
            validity,
            presets::priced(presets::Price {
                bits: 20,
                above: None
            })
        );
        let (_, default_validity, void_work) =
            programs_from_json(r#"{ "access": true, "voidWork": 22 }"#).unwrap();
        assert_eq!(void_work, Some(22));
        assert_eq!(default_validity, presets::always());
        for refused in [
            "[]",
            r#"{ "validity": true }"#,
            r#"{ "access": true, "acess": true }"#,
            r#"{ "access": true, "voidWork": 0 }"#,
            r#"{ "access": { "==": [{ "var": "chainroot" }, { "var": "owner" }] } }"#,
            r#"{ "access": { "spend": [1, 2] } }"#,
            r#"{ "access": { "==": [1] } }"#,
            r#"{ "access": { "==": [1, -1] } }"#,
            r#"{ "access": { "bytes": "xyz" } }"#,
            r#"{ "access": null }"#,
        ] {
            assert!(programs_from_json(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn rules_that_ask_the_owner_for_work_are_refused() {
        use sameroot_core::logic::presets;
        let owner = SecretKey::from_seed([5; 32]).public();
        let mut genesis = Genesis::new("x", owner, presets::open_project(), 1);
        genesis.contract.validity = presets::priced(presets::Price {
            bits: 20,
            above: None,
        });
        check_owner_writes_free(&genesis).unwrap();
        let (_, everyone_pays, _) = programs_from_json(
            r#"{ "access": true, "validity": { ">=": [{ "var": "work" }, 9] } }"#,
        )
        .unwrap();
        genesis.contract.validity = everyone_pays;
        assert!(
            check_owner_writes_free(&genesis)
                .unwrap_err()
                .contains("9 bits")
        );
        let (_, large_values_cost, _) = programs_from_json(
            r#"{ "access": true, "validity": { "or": [
                { "<=": [{ "var": "valueSize" }, 10] }, { ">=": [{ "var": "work" }, 9] }] } }"#,
        )
        .unwrap();
        genesis.contract.validity = large_values_cost;
        assert!(check_owner_writes_free(&genesis).is_err());
        let (nobody_writes, always, _) = programs_from_json(r#"{ "access": false }"#).unwrap();
        genesis.contract.access = nobody_writes;
        genesis.contract.validity = always;
        assert!(
            check_owner_writes_free(&genesis)
                .unwrap_err()
                .contains("refuse the owner")
        );
    }

    #[test]
    fn a_certificate_shows_if_it_is_voided_expired_or_valid() {
        let day = 24 * 3600 * 1000;
        assert_eq!(certificate_state(true, None, 9 * day, day), "voided");
        assert_eq!(
            certificate_state(false, Some("a9f5659ebb00aeb9"), 9 * day, day),
            "voided through a9f5659e"
        );
        assert_eq!(certificate_state(false, None, day, day), "expired");
        assert_eq!(certificate_state(false, None, 9 * day, day), "8 days left");
    }

    #[test]
    fn create_db_takes_only_known_options_with_values() {
        let key = "ab".repeat(32);
        let options = create_db_options(&[
            "--access",
            "shared-writers",
            "--writers",
            &key,
            "--put-only",
            "--max-value",
            "100",
            "--resolution",
            "earliest",
            "--negate",
            "both",
        ])
        .unwrap();
        assert_eq!(options.max_value, Some(100));
        assert_eq!(describe(&options.access), "shared-writers (1) · put-only");
        assert_eq!(options.rule.name(), "earliest");
        assert_eq!(options.negate.name(), "both");
        let defaults = create_db_options(&[]).unwrap();
        assert_eq!(describe(&defaults.access), "own-subspace");
        assert_eq!(defaults.max_value, None);

        for refused in [
            &["--acess", "owner-only"][..],
            &["--access", "open-project", "--put-only"],
            &["--access=owner-only"],
            &["--access"],
            &["--access", "--put-only"],
            &["--put-only", "--put-only"],
            &["--access", "owner-only", "--access", "owner-only"],
            &["extra"],
            &["--max-value", "lots"],
            &["--price", "0"],
            &["--price", "cheap"],
            &["--price-above", "4096:24"],
            &["--price", "20", "--price-above", "4096"],
            &["--price", "20", "--price-above", "4096:20"],
            &["--price", "20", "--rules", "rules.json"],
        ] {
            assert!(create_db_options(refused).is_err(), "{refused:?}");
        }
        let twice = format!("{key},{key}");
        assert!(create_db_options(&["--access", "writers", "--writers", &twice]).is_err());
    }

    #[test]
    fn misplaced_arguments_are_refused_before_the_node_is_asked() {
        let run_words = |words: &[&str]| run(words.iter().map(|w| w.to_string()).collect());
        let refusal = run_words(&["owner", "create-db", "--access", "owner-only"]).unwrap_err();
        assert!(refusal.contains("cannot start with -"), "{refusal}");
        for command in [&["negate", "abc", "--shared"][..], &["certs", "--shared"]] {
            let refusal = run_words(command).unwrap_err();
            assert!(refusal.contains("--shared works only"), "{refusal}");
        }
        let refusal = run_words(&["get", "notes/a", "--shared", "--subspace", "ab"]).unwrap_err();
        assert!(refusal.starts_with("usage: sameroot get"), "{refusal}");
        let refusal = run_words(&["prove", "notes/a", "--root", "abc"]).unwrap_err();
        assert!(refusal.contains("64 hex digits"), "{refusal}");
        let refusal = run_words(&["get", "notes/a", "--root", &"ab".repeat(32)]).unwrap_err();
        assert!(
            refusal.contains("--root works only with prove"),
            "{refusal}"
        );
        let refusal = run_words(&["prove", "notes/a", "--shared", "--subspace", "ab"]).unwrap_err();
        assert!(refusal.starts_with("usage: sameroot prove"), "{refusal}");
    }

    fn greeting_proof() -> (ReadProof, AskedKey) {
        let owner = SecretKey::from_seed([0x21; 32]);
        let mut genesis = Genesis::new(
            "demo",
            owner.public(),
            sameroot_core::logic::presets::own_subspace(),
            1,
        );
        genesis.nonce = [0; 16];
        let genesis = genesis.sign(&owner);
        let path = Path::from_strs(["demo", "greeting"]);
        let entry = sameroot_core::Header {
            db: genesis.id(),
            subspace: Subspace::Owner(owner.public()),
            path: path.clone(),
            op: Op::Put,
            ts: 7,
            exp: None,
            value_size: 5,
            value_hash: sameroot_core::value_hash(b"hello"),
            target: None,
            signer: owner.public(),
            cert: None,
            work: 0,
        }
        .sign(&owner);
        let trie = Trie::build([(Kind::Entry, entry.id())]);
        let read_proof = ReadProof {
            record_id: entry.id(),
            entry: entry.encode(),
            value: Some(b"hello".to_vec()),
            certificates: Vec::new(),
            genesis: genesis.encode(),
            root: trie.root(),
            count: 1,
            inclusion: trie.prove(&entry.id()),
        };
        let asked = AskedKey {
            database: Some(genesis.id()),
            subspace: Some(Subspace::Owner(owner.public())),
            path,
        };
        (read_proof, asked)
    }

    #[test]
    fn prove_prints_every_check_and_the_value_only_when_verified() {
        let (read_proof, asked) = greeting_proof();
        let verdict = verify_read(&read_proof, &read_proof.root, &asked).unwrap();
        let report = prove_report(&verdict, &read_proof, false, 100);
        assert_eq!(report.iter().filter(|l| l.starts_with("check ")).count(), 8);
        assert!(report.iter().all(|l| !l.contains("FAILED")));
        assert!(report.contains(&"verified  yes".to_owned()));
        assert!(report.contains(&"value     hello".to_owned()));
        assert!(report.iter().any(|l| l.contains("the node's root)")));

        let mut other_root = read_proof.root;
        other_root.0[31] ^= 1;
        let verdict = verify_read(&read_proof, &other_root, &asked).unwrap();
        let report = prove_report(&verdict, &read_proof, true, 100);
        assert!(report.contains(&"check     inclusion        FAILED".to_owned()));
        assert!(report.contains(&"verified  no".to_owned()));
        assert!(report.iter().any(|l| l.contains("the node's root differs")));
        assert!(report.iter().all(|l| !l.starts_with("value")));
    }

    #[test]
    fn create_db_refuses_db_and_an_empty_writers_list() {
        let run_words = |words: &[&str]| run(words.iter().map(|w| w.to_string()).collect());
        let refusal = run_words(&["owner", "create-db", "notes", "--db", "abcd"]).unwrap_err();
        assert!(refusal.contains("--db does not apply"), "{refusal}");
        let refusal = run_words(&["--db", "abcd", "owner", "create-db", "notes"]).unwrap_err();
        assert!(refusal.contains("--db does not apply"), "{refusal}");
        for empty in ["", ",", " , "] {
            let refusal = create_db_options(&["--access", "writers", "--writers", empty])
                .err()
                .unwrap_or_default();
            assert!(refusal.contains("at least one key"), "{empty:?}: {refusal}");
            assert!(
                create_db_options(&["--writers", empty]).is_err(),
                "{empty:?}"
            );
        }
    }

    #[test]
    fn join_cancel_needs_exactly_one_id() {
        let run_words = |words: &[&str]| run(words.iter().map(|w| w.to_string()).collect());
        for command in [&["join", "--cancel"][..], &["join", "--cancel", "ab", "cd"]] {
            let refusal = run_words(command).unwrap_err();
            assert!(
                refusal.starts_with("usage: sameroot join --cancel"),
                "{refusal}"
            );
        }
    }

    #[test]
    fn an_owner_key_open_to_other_users_is_refused() {
        let dir = std::env::temp_dir().join(format!("sameroot-owner-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("owner.key");
        std::fs::write(&path, [7u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let refusal = owner_key_at(&path).unwrap_err();
        assert!(refusal.contains(&path.display().to_string()), "{refusal}");
        assert!(
            refusal.contains(&format!("chmod 600 {}", path.display())),
            "{refusal}"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            owner_key_at(&path).unwrap().public(),
            SecretKey::from_seed([7; 32]).public()
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(owner_key_at(&path).unwrap_err().contains("owner init"));
    }

    #[test]
    fn status_shows_a_write_error_and_values_of_the_wrong_size_only_when_present() {
        let mut healthy = Map::new();
        healthy.insert("valuesWrongSize", Value::Uint(0));
        assert!(database_problems(&healthy).is_empty());

        let mut broken = Map::new();
        broken
            .insert("writeError", Value::Text("no certificate".into()))
            .insert("valuesWrongSize", Value::Uint(2));
        let problems = database_problems(&broken);
        assert_eq!(problems.len(), 2);
        assert_eq!(problems[0], "write error: no certificate");
        assert!(problems[1].contains(": 2 "), "{}", problems[1]);
    }

    #[test]
    fn the_version_is_printed_without_a_node() {
        assert_eq!(run(vec!["--version".to_owned()]), Ok(()));
    }

    #[test]
    fn short_never_panics() {
        assert_eq!(short("shared", 8), "shared");
        assert_eq!(short("?", 16), "?");
        assert_eq!(short("0123456789abcdef0123", 16), "0123456789abcdef");
        assert_eq!(short("", 4), "");
    }

    #[test]
    fn times_and_certificate_prefixes() {
        assert_eq!(parse_time("1700000000000"), Ok(1_700_000_000_000));
        assert!(parse_time("now").unwrap() > 1_700_000_000_000);
        assert!(parse_time("yesterday").is_err());

        let cert = |id: &str| {
            let mut m = Map::new();
            m.insert("id", Value::Text(id.into()));
            Value::Map(m)
        };
        let certs = [cert("abc123"), cert("abd456"), cert("ff0000")];
        assert_eq!(find_cert(&certs, "ABC").unwrap().text("id"), Some("abc123"));
        assert!(find_cert(&certs, "ab").unwrap_err().contains("matches 2"));
        assert!(find_cert(&certs, "00").is_err());

        let a = Digest([1; 32]);
        let b = Digest([2; 32]);
        let bytes: Vec<u8> = [a.0, b.0].concat();
        assert_eq!(ids(&bytes), vec![a, b]);
        assert!(ids(&bytes[..40]).len() == 1, "a partial id is dropped");
    }

    #[test]
    fn device_certificates_last_and_cover_the_owner() {
        let owner = SecretKey::from_seed([1; 32]);
        let device = SecretKey::from_seed([2; 32]).public();
        let c = device_cert(&owner, Digest([3; 32]), device, u64::MAX, None);
        assert_eq!(
            c.cert.not_after,
            u64::MAX,
            "saturates instead of overflowing"
        );
        assert_eq!(c.cert.subject, device);
        assert_eq!(c.cert.area.subspace, Subspace::Owner(owner.public()));
        // The certificate a delegation prints decodes back.
        assert_eq!(SignedCert::decode(&c.encode()).unwrap(), c);
    }
}
