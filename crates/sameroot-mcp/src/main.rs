//! `sameroot-mcp`: shared memory for AI agents, an MCP server over the local node.
//!
//! It speaks MCP over stdio (JSON-RPC 2.0, one message per line) and talks to the
//! node (`samerootd`) over its Unix socket. Every agent on every machine that runs
//! a node of the same database sees the same memory: a write here is a signed
//! ledger record, pushed to the other nodes at once.
//!
//! The ledger is readable by every node, so the application protects what it stores
//! (`sameroot-seal`): values are sealed, and key names are hidden: a name such as
//! `notes/topic` is stored as `~/<token>/<token>`, with the real name inside the
//! sealed value. Signed headers (who wrote, when, sizes) stay public.
//!
//! Environment:
//! - `SAMEROOT_HOME`: the node's home (default `~/.sameroot`); its socket is
//!   `samerootd.sock` there.
//! - `SAMEROOT_DB`: the database (id or prefix); required when the node holds more
//!   than one.
//! - `SAMEROOT_MEMORY_KEY`: the memory key file (default `$SAMEROOT_HOME/memory.key`),
//!   32 random bytes shared by the owner's devices. Create one with
//!   `sameroot-mcp keygen`.
//! - `SAMEROOT_AGENT`: this agent's name (e.g. `claude`, `codex`, `agy`); the node
//!   signs its writes with a key of its own, certified by the device.
//! - `SAMEROOT_PLAIN_NAMES=1`: store key names as they are (values are still sealed).
//! - `SAMEROOT_ALLOW_PLAINTEXT=1`: write unsealed values when there is no key.
//! - `SAMEROOT_WRITE_PREFIXES`: names that this agent may write or delete, as a
//!   comma-separated list of prefixes such as `decisions/app,inbox`. A prefix covers
//!   whole components. Without it, the agent may write every name. A setting that
//!   names no prefix, such as `,`, is an error.
//! - `SAMEROOT_HTTP_TOKEN`: with `--http`, the bearer token that every request must
//!   carry. It is required when the address is not a loopback address.
//!
//! `sameroot-mcp --http <address:port>` speaks MCP over streamable HTTP instead of
//! stdio: each `POST /mcp` carries one JSON-RPC message (or a batch) and gets its
//! answer as `application/json`. It serves one request at a time and does no
//! authentication of its own beyond the token: put it behind a proxy that does.
//! - `SAMEROOT_SUBSPACE=shared`: use the shared subspace, for databases whose rules let
//!   many writers write there (`public-shared`, `shared-writers`,
//!   `namespace-per-writer`). Each agent writes under `agents/<its key>/`, signed by a
//!   key of its own that has no certificate; `memory_get`, `memory_provenance`,
//!   `memory_verify` and `memory_list` take a `writer` to read another agent's keys.
//!   Names there are hidden with the writer's key mixed in, so equal names of two
//!   agents give unrelated tokens.
//!
//! `memory_verify` checks a value here, not in the node: it decodes the node's `prove`
//! answer and checks the genesis, the certificate chain, the rules, the signature, the
//! value and a proof of inclusion against a root that the agent may give
//! (`sameroot_core::read_proof`).
//!
//! Values are sealed for the subspace that the write goes to (`shared`, or the node's
//! `writesAs`), and opened with the subspace of their entry.

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;

use sameroot_core::cbor::{Map, Value};
use sameroot_core::{AskedKey, Digest, Path, PublicKey, ReadProof, Subspace, verify_read};
use sameroot_rpc::{Fields, request};
use sameroot_seal::{
    HIDDEN_ROOT, MemoryKey, SealedSubspace, is_hidden_path, is_sealed, sealed_key_id,
};
use serde_json::{Value as Json, json};

const PROTOCOL_VERSION: &str = "2025-06-18";
const INSTRUCTIONS: &str = "Shared memory across this user's agents and machines, backed by a Sameroot \
node. Keys are paths like `notes/topic` or `tasks/42`; values are JSON. memory_set writes (it reaches \
the user's other machines within about a second), memory_get reads one key, memory_list lists a \
prefix, memory_delete deletes, memory_provenance tells who wrote a key and when, memory_verify checks \
the signatures and the proof of inclusion of a key's value here, against a root that may come from \
another machine. Values and key names are encrypted with the user's memory key (memory_status shows it); the depth of a key, who wrote it \
and when stay visible to the nodes. Still don't store credentials.";

/// The marker of the envelope that carries the real name inside a sealed value.
const ENVELOPE: &str = "$sameroot";

/// Keys per `memory_list` page by default, and at most.
const LIST_PAGE: u64 = 100;
const LIST_MAX: u64 = 1000;
/// Records that a check of the memory key looks at.
const KEY_SAMPLE: u64 = 100;

/// A call to the node: request in, response (with `ok: true`) or error out.
type Rpc<'a> = &'a dyn Fn(Map) -> Result<Map, String>;

/// What the tools need besides the node: the memory key and the database id.
struct Ctx {
    key: Option<MemoryKey>,
    hide_names: bool,
    allow_plaintext: bool,
    db_prefix: String,
    db: RefCell<Option<SelectedDatabase>>,
    /// `SAMEROOT_SUBSPACE=shared`: keys live in the shared subspace, under
    /// `agents/<writer key>/`.
    shared: bool,
    /// This agent's key in the shared subspace, once the node told it.
    own_writer: RefCell<Option<String>>,
    /// `SAMEROOT_WRITE_PREFIXES`: the prefixes that this agent may write under, each
    /// as its components; empty: every name.
    write_prefixes: Vec<Vec<String>>,
    /// The subspace (`writesAs`) in which the last check found no value that another
    /// memory key sealed, so that a write does not repeat the check.
    checked_subspace: RefCell<Option<String>>,
}

/// The records that a check of the memory key looked at.
#[derive(Default)]
struct KeySample {
    /// The number of values sealed with the key of this machine.
    ours: usize,
    /// The stored paths of values sealed with another key.
    foreign_paths: Vec<String>,
    /// The ids of the other keys.
    foreign_ids: std::collections::BTreeSet<String>,
    /// The number of values that are not sealed.
    plain: usize,
}

/// The selected database, as the node's `status` told it.
#[derive(Clone, Copy)]
struct SelectedDatabase {
    /// The id of the database, as the node listed it when it was selected.
    id: [u8; 32],
    /// The origin of the database's succession chain: values are sealed for it.
    origin: [u8; 32],
    /// The subspace this node writes in (`writesAs`), as the node told it last.
    writes_as: Option<SealedSubspace>,
    /// Whether the rules take writes only in the shared subspace.
    takes_only_shared_writes: bool,
    /// Whether the rules are `open-project`: a device without a certificate writes in the
    /// shared subspace.
    is_open_project: bool,
    /// The owner of the database, when the node tells it.
    owner: Option<[u8; 32]>,
}

/// Where the keys of one writer live: the path prefix and, in the shared subspace,
/// the writer whose key is mixed into the hidden names.
struct Namespace {
    prefix: String,
    writer: Option<[u8; 32]>,
    /// The subspace to read when it is not the usual one of this memory: the owner's, for
    /// `writer: "owner"` in the shared subspace.
    subspace: Option<String>,
}

/// The `writer` that names the records of the owner and their devices.
const OWNER_WRITER: &str = "owner";

/// Bytes ready to store: sealed for a subspace, or plain when there is no key.
struct Prepared {
    bytes: Vec<u8>,
    sealed_for: Option<SealedSubspace>,
}

/// The node's answer for the first stored path of a name that has an entry.
struct Found {
    /// The stored path that was asked.
    path: String,
    /// The node's answer (with `entry`).
    answer: Map,
}

/// A value as read back: the name it was stored under, the value, and how it was
/// protected.
struct Opened {
    name: Option<String>,
    value: Json,
    sealed: bool,
}

fn home() -> PathBuf {
    std::env::var_os("SAMEROOT_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".sameroot")
        })
}

/// The memory key that this server uses: none for `SAMEROOT_MEMORY_KEY=none` (`setting`),
/// also when a key file exists, otherwise the key in the file at `path`.
fn chosen_memory_key(
    setting: Option<&str>,
    path: &std::path::Path,
) -> Result<Option<MemoryKey>, String> {
    if setting == Some("none") {
        return Ok(None);
    }
    MemoryKey::load(path).map_err(|e| format!("memory key {}: {e}", path.display()))
}

fn key_path() -> PathBuf {
    std::env::var_os("SAMEROOT_MEMORY_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join("memory.key"))
}

/// Adds the database and the agent of this server to a request. A request that names a
/// database keeps it. With an agent, the node signs the writes with the key of that agent
/// (design 0004 §3).
fn with_selection(mut req: Map, db: &str, agent: &str) -> Map {
    if !db.is_empty() && req.get("db").is_none() {
        req.insert("db", Value::Text(db.to_owned()));
    }
    if !agent.is_empty() {
        req.insert("agent", Value::Text(agent.to_owned()));
    }
    req
}

fn node_rpc(req: Map) -> Result<Map, String> {
    let socket = home().join("samerootd.sock");
    let req = with_selection(
        req,
        &std::env::var("SAMEROOT_DB").unwrap_or_default(),
        &std::env::var("SAMEROOT_AGENT").unwrap_or_default(),
    );
    let resp = sameroot_rpc::call(&socket, &req).map_err(|e| {
        format!(
            "no Sameroot node at {} ({e}); is samerootd running?",
            socket.display()
        )
    })?;
    match resp.flag("ok") {
        Some(true) => Ok(resp),
        _ => Err(resp.text("error").unwrap_or("request failed").to_owned()),
    }
}

fn bytes_from_hex<const LEN: usize>(text: &str) -> Option<[u8; LEN]> {
    if text.len() != 2 * LEN {
        return None;
    }
    let mut out = [0u8; LEN];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * index..2 * index + 2)?, 16).ok()?;
    }
    Some(out)
}

fn decode_plain(bytes: &[u8]) -> Json {
    match std::str::from_utf8(bytes) {
        Ok(s) => serde_json::from_str(s).unwrap_or_else(|_| Json::String(s.to_owned())),
        Err(_) => json!({ "binary": sameroot_core::hash::hex(bytes) }),
    }
}

impl Ctx {
    /// The full id of the selected database (sealed values are bound to it).
    /// The id values are sealed for: the origin of the database's succession chain
    /// (the node derives it), so a value carried into a successor opens there too and
    /// every client of the chain seals alike, whichever member `SAMEROOT_DB` names.
    fn db(&self, rpc: Rpc) -> Result<[u8; 32], String> {
        Ok(self.selected_database(rpc)?.origin)
    }

    /// The selected database: the origin of its chain and the subspace this node
    /// writes in, from the node's `status`, asked once.
    ///
    /// Without `SAMEROOT_DB`, a database already succeeded by another isn't a
    /// candidate of its own: requests go to its successor. A node that predates
    /// origins gives no origin; then the database's own id is the origin.
    fn selected_database(&self, rpc: Rpc) -> Result<SelectedDatabase, String> {
        if let Some(selected) = *self.db.borrow() {
            return Ok(selected);
        }
        let r = rpc(request("status"))?;
        let dbs: Vec<&Map> = r
            .list("databases")
            .unwrap_or(&[])
            .iter()
            .filter_map(|d| match d {
                Value::Map(m) => Some(m),
                _ => None,
            })
            .filter(|m| {
                m.text("id")
                    .is_some_and(|id| id.starts_with(&self.db_prefix))
            })
            .filter(|m| !self.db_prefix.is_empty() || m.flag("followed") != Some(true))
            .collect();
        let [m] = dbs.as_slice() else {
            return Err("can't tell which database this memory is: set SAMEROOT_DB".into());
        };
        let id = match (m.text("origin"), m.text("id")) {
            (Some(o), _) => o,
            (None, Some(id)) if m.get("successor").is_none() && m.get("followed").is_none() => id,
            _ => {
                return Err(
                    "the node doesn't hold the first database of this one's succession chain, \
                     so values can't be sealed for it: join the predecessor too"
                        .into(),
                );
            }
        };
        let own_id = m
            .text("id")
            .ok_or("the node listed a database without an id")?;
        let selected = SelectedDatabase {
            id: bytes_from_hex(own_id).ok_or("bad database id from the node")?,
            origin: bytes_from_hex(id).ok_or("bad database id from the node")?,
            writes_as: m.text("writesAs").and_then(|text| text.parse().ok()),
            takes_only_shared_writes: m.text("rules").is_some_and(|rules| {
                ["public-shared", "shared-writers", "namespace-per-writer"]
                    .iter()
                    .any(|preset| rules.starts_with(preset))
            }),
            is_open_project: m
                .text("rules")
                .is_some_and(|rules| rules.starts_with("open-project")),
            owner: m.text("owner").and_then(bytes_from_hex),
        };
        *self.db.borrow_mut() = Some(selected);
        Ok(selected)
    }

    /// The subspace that a write goes to: the shared subspace in shared mode,
    /// otherwise the subspace that the node writes in now. The node is asked before
    /// each sealed write (`write.subspace`), so that a change of the write identity
    /// since the last write (e.g. a certificate was added) is in the first commit. A
    /// node without that request gives its `status` again instead.
    fn write_subspace(&self, rpc: Rpc) -> Result<SealedSubspace, String> {
        if self.shared {
            return Ok(SealedSubspace::Shared);
        }
        self.selected_database(rpc)?;
        let asked = match rpc(request("write.subspace")) {
            Ok(answer) => answer
                .text("writesAs")
                .and_then(|text| text.parse::<SealedSubspace>().ok()),
            Err(e) if e.starts_with("unknown op") => {
                *self.db.borrow_mut() = None;
                self.selected_database(rpc)?.writes_as
            }
            Err(e) => return Err(e),
        };
        let subspace = asked.ok_or_else(|| {
            "the node did not tell the subspace it writes in (`writesAs`), so values can't be \
             sealed for it: update samerootd"
                .to_owned()
        })?;
        self.note_write_subspace(subspace);
        Ok(subspace)
    }

    /// Takes the subspace that the node reports for a write as the one it writes in,
    /// when it is not the one known before (e.g. a certificate was added between the
    /// question and the write).
    fn note_write_subspace(&self, written_in: SealedSubspace) {
        if let Some(selected) = self.db.borrow_mut().as_mut() {
            selected.writes_as = Some(written_in);
        }
    }

    /// The writer whose keys a request is about, as 64 hex digits: `writer` when
    /// given, otherwise this agent's own key in the shared subspace.
    fn writer_hex(&self, writer: Option<&str>, rpc: Rpc) -> Result<String, String> {
        if let Some(w) = writer {
            if w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(w.to_ascii_lowercase());
            }
            return Err(
                "`writer` must be a key of 64 hex digits, `owner`, or `all` in memory_list".into(),
            );
        }
        if let Some(own) = self.own_writer.borrow().clone() {
            return Ok(own);
        }
        let own = rpc(request("agent.key"))?
            .text("key")
            .ok_or("the node did not give this agent's key")?
            .to_owned();
        *self.own_writer.borrow_mut() = Some(own.clone());
        Ok(own)
    }

    /// Where a writer's keys live: under `agents/<writer>/` in the shared subspace,
    /// with names hidden for that writer; at the root otherwise.
    fn namespace(&self, writer: Option<&str>, rpc: Rpc) -> Result<Namespace, String> {
        if !self.shared {
            return Ok(Namespace {
                prefix: String::new(),
                writer: None,
                subspace: None,
            });
        }
        if writer == Some(OWNER_WRITER) {
            return Ok(Namespace {
                prefix: String::new(),
                writer: None,
                subspace: Some(self.owner_hex(rpc)?),
            });
        }
        let writer_hex = self.writer_hex(writer, rpc)?;
        Ok(Namespace {
            writer: Some(
                bytes_from_hex(&writer_hex).ok_or("the node gave a bad key for this agent")?,
            ),
            prefix: format!("agents/{writer_hex}/"),
            subspace: None,
        })
    }

    /// The key of the owner of the selected database, in hex.
    fn owner_hex(&self, rpc: Rpc) -> Result<String, String> {
        self.selected_database(rpc)?
            .owner
            .map(|owner| sameroot_core::hash::hex(&owner))
            .ok_or_else(|| "the node did not tell the owner of the database".into())
    }

    /// Adds what selects the subspace of `namespace` to a read.
    fn read_from(&self, namespace: &Namespace, mut m: Map) -> Map {
        match &namespace.subspace {
            Some(subspace) => {
                m.insert("subspace", Value::Text(subspace.clone()));
                m
            }
            None => self.in_subspace(m, false),
        }
    }

    /// Adds what selects the shared subspace to a node request.
    fn in_subspace(&self, mut m: Map, writes: bool) -> Map {
        if self.shared {
            if writes {
                m.insert("shared", Value::Bool(true));
            } else {
                m.insert("subspace", Value::Text("shared".into()));
            }
        }
        m
    }

    /// The key that hides names, if names are hidden.
    fn hider(&self) -> Option<&MemoryKey> {
        self.key.as_ref().filter(|_| self.hide_names)
    }

    /// Where a name is stored in `namespace`: the prefix, then the hidden path (for
    /// the writer of the namespace in the shared subspace), or the name itself.
    fn stored_path(&self, namespace: &Namespace, name: &str) -> String {
        let inner_path = match (self.hider(), &namespace.writer) {
            (Some(k), Some(writer)) => k.hide_path_for_writer(writer, name),
            (Some(k), None) => k.hide_path(name),
            (None, _) => name.to_owned(),
        };
        format!("{}{inner_path}", namespace.prefix)
    }

    /// The bytes to store for `value` under `name` (at `path`): sealed for the
    /// subspace that the write goes to, with the real name inside when names are
    /// hidden.
    fn seal(&self, path: &str, name: &str, value: &Json, rpc: Rpc) -> Result<Prepared, String> {
        let body = if self.hider().is_some() {
            json!({ ENVELOPE: 1, "key": name, "value": value })
        } else {
            value.clone()
        };
        self.check_writes_allowed()?;
        let plain = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        match &self.key {
            Some(k) => {
                let subspace = self.write_subspace(rpc)?;
                Ok(Prepared {
                    bytes: k.seal(&self.db(rpc)?, &subspace, path, &plain),
                    sealed_for: Some(subspace),
                })
            }
            None => Ok(Prepared {
                bytes: plain,
                sealed_for: None,
            }),
        }
    }

    /// Refuses every write (a value or a deletion) when there is no memory key and
    /// `SAMEROOT_ALLOW_PLAINTEXT=1` is not set: without a key a name would enter the
    /// shared ledger in plain text.
    fn check_writes_allowed(&self) -> Result<(), String> {
        if self.key.is_some() || self.allow_plaintext {
            return Ok(());
        }
        if std::env::var("SAMEROOT_MEMORY_KEY").as_deref() == Ok("none") {
            return Err(
                "SAMEROOT_MEMORY_KEY=none writes values that are not encrypted: also set \
                 SAMEROOT_ALLOW_PLAINTEXT=1 if everyone with the database id may read them"
                    .into(),
            );
        }
        Err(format!(
            "no memory key at {}: values are encrypted before they enter the shared ledger. \
             If this memory is also on another machine, copy memory.key from there \
             (`scp -p`): a second key splits the memory. Only for a new memory, create a key \
             with `sameroot-mcp keygen`. SAMEROOT_ALLOW_PLAINTEXT=1 allows values that are \
             not encrypted",
            key_path().display()
        ))
    }

    /// The warning that this machine writes outside the memory of the database owner,
    /// because it has no certificate. Such a machine sees only its own records, and the
    /// other machines do not see them. When the rules take writes only in the shared
    /// subspace, the warning says to use it instead. None in the shared subspace, where no
    /// certificate is needed.
    fn missing_certificate_warning(&self, rpc: Rpc) -> Option<String> {
        if self.shared {
            return None;
        }
        if self.selected_database(rpc).ok()?.takes_only_shared_writes {
            return Some(
                "the rules of this database take writes only in the shared subspace: set \
                 SAMEROOT_SUBSPACE=shared for this server"
                    .to_owned(),
            );
        }
        let write_right = rpc(request("write.subspace")).ok()?;
        if write_right.flag("delegated") != Some(false) {
            return None;
        }
        if self.selected_database(rpc).ok()?.is_open_project {
            return Some(
                "this machine has no certificate from the owner of this open project, so it \
                 cannot write the owner's records. To contribute, set \
                 SAMEROOT_SUBSPACE=shared for this server; `writer: \"owner\"` then reads the \
                 owner's records"
                    .to_owned(),
            );
        }
        Some(format!(
            "this machine has no certificate from the owner of the database, so it uses a \
             separate area: it does not see the notes of the other machines, and they do not \
             see its notes. On the owner's machine run `sameroot owner delegate {} {} --name \
             <name>`, then here `sameroot cert add <certificate>`. Notes already written here \
             stay in the separate area: write them again after that",
            write_right.text("db")?,
            write_right.text("writesAs")?,
        ))
    }

    /// Adds the certificate warning to a refusal by the rules of the database, which is
    /// the usual result of a missing certificate.
    fn explain_refusal(&self, refusal: String, rpc: Rpc) -> String {
        if !refusal.contains("access refused") {
            return refusal;
        }
        match self.missing_certificate_warning(rpc) {
            Some(warning) => format!("{refusal}: {warning}"),
            None => refusal,
        }
    }

    /// The warning that the memory has values sealed with another memory key, from a
    /// sample of its records. When this machine reads a part of the values, the warning
    /// does not say which key is the right one, and never to replace the key here. None
    /// in the shared subspace, where other writers may have keys of their own.
    fn foreign_key_warning(&self, repeat_check: bool, rpc: Rpc) -> Option<String> {
        if self.shared {
            return None;
        }
        let subspace = rpc(request("write.subspace"))
            .ok()?
            .text("writesAs")?
            .to_owned();
        if !repeat_check && self.checked_subspace.borrow().as_deref() == Some(&*subspace) {
            return None;
        }
        let own_id = self.key.as_ref().map(MemoryKey::id_hex);
        let sample = sample_keys(None, own_id.as_deref(), rpc)?;
        if sample.foreign_paths.is_empty() {
            let is_conclusive = sample.ours > 0 || (own_id.is_none() && sample.plain > 0);
            *self.checked_subspace.borrow_mut() = is_conclusive.then_some(subspace);
            return None;
        }
        *self.checked_subspace.borrow_mut() = None;
        let foreign_ids = sample
            .foreign_ids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let Some(own_id) = own_id else {
            return Some(format!(
                "the values of this memory are sealed with the memory key {foreign_ids}, and \
                 this machine has no key, so it cannot find or read them. Copy memory.key from \
                 the machine that has it to {} (`scp -p`), and start the agent again. Do not \
                 create a new key",
                key_path().display(),
            ));
        };
        if sample.ours == 0 {
            return Some(format!(
                "the values of this memory are sealed with the memory key {foreign_ids}, and \
                 this machine has the key {own_id}, so it cannot find or read them. Compare \
                 `sameroot-mcp key-id` on the machines. If the key of the other machine is the \
                 right one, move {} to a backup, copy memory.key from the other machine \
                 (`scp -p`), and start the agent again",
                key_path().display(),
            ));
        }
        let shown_paths = sample
            .foreign_paths
            .iter()
            .take(3)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "{} record(s) of this memory are sealed with another memory key ({foreign_ids}) \
             than the key of this machine ({own_id}), so a machine wrote with a different key. \
             Do not replace a key yet: compare `sameroot-mcp key-id` on the machines, and keep \
             the key that opens the notes you need. When all machines have that key, write the \
             lost notes again and remove the unreadable records with memory_delete: {shown_paths}",
            sample.foreign_paths.len(),
        ))
    }

    /// Adds `warnings` to an answer when the setup of this machine keeps it apart from
    /// the memory of the other machines. `repeat_check` looks at the memory key again,
    /// also after a check without a result.
    fn with_setup_warnings(&self, mut answer: Json, repeat_check: bool, rpc: Rpc) -> Json {
        let warnings: Vec<String> = [
            self.missing_certificate_warning(rpc),
            self.foreign_key_warning(repeat_check, rpc),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !warnings.is_empty() {
            answer["warnings"] = json!(warnings);
        }
        answer
    }

    /// Refuses a write or a deletion of `name` outside `SAMEROOT_WRITE_PREFIXES`, when
    /// the list is set. A prefix covers whole components: `inbox` covers `inbox/a`,
    /// not `inboxes/a`.
    fn check_name_writable(&self, name: &str) -> Result<(), String> {
        if self.write_prefixes.is_empty() {
            return Ok(());
        }
        let name_components: Vec<&str> = name.split('/').collect();
        let covered = self.write_prefixes.iter().any(|prefix| {
            name_components.len() > prefix.len()
                && name_components
                    .iter()
                    .zip(prefix)
                    .all(|(part, allowed)| part == allowed)
        });
        if covered {
            return Ok(());
        }
        Err(format!(
            "this agent may write only under {}: {name} is outside",
            self.write_prefix_names().join(", ")
        ))
    }

    /// The write prefixes as text, such as `decisions/app/`.
    fn write_prefix_names(&self) -> Vec<String> {
        self.write_prefixes
            .iter()
            .map(|prefix| format!("{}/", prefix.join("/")))
            .collect()
    }

    /// Reads stored bytes found at `path` in `subspace` (the node's text: `shared` or
    /// a key in hex).
    fn open(&self, path: &str, subspace: &str, bytes: &[u8], rpc: Rpc) -> Opened {
        if !is_sealed(bytes) {
            return Opened {
                name: None,
                value: decode_plain(bytes),
                sealed: false,
            };
        }
        let Some(k) = &self.key else {
            return Opened {
                name: None,
                value: json!({ "sealed": true, "readable": false, "reason": "no memory key on this machine" }),
                sealed: true,
            };
        };
        let opened = subspace
            .parse::<SealedSubspace>()
            .map_err(|e| format!("the node gave a bad subspace for this entry: {e}"))
            .and_then(|subspace| {
                let origin = self.db(rpc)?;
                k.open(&origin, &subspace, path, bytes)
                    .map_err(|e| e.to_string())
            });
        match opened {
            Ok(plain) => {
                let body = decode_plain(&plain);
                if body.get(ENVELOPE) == Some(&json!(1)) {
                    Opened {
                        name: body["key"].as_str().map(str::to_owned),
                        value: body["value"].clone(),
                        sealed: true,
                    }
                } else {
                    Opened {
                        name: None,
                        value: body,
                        sealed: true,
                    }
                }
            }
            Err(e) => Opened {
                name: None,
                value: json!({ "sealed": true, "readable": false, "reason": e,
                               "keyId": sealed_key_id(bytes).unwrap_or_default() }),
                sealed: true,
            },
        }
    }

    /// The node's entry for `name` (see [`Ctx::find_answer`]).
    fn find(
        &self,
        name: &str,
        deleted_ok: bool,
        writer: Option<&str>,
        rpc: Rpc,
    ) -> Result<Option<Map>, String> {
        Ok(self
            .find_answer("get", name, deleted_ok, writer, rpc)?
            .and_then(|found| match found.answer.get("entry") {
                Some(Value::Map(entry)) => Some(entry.clone()),
                _ => None,
            }))
    }

    /// The node's answer to `op` (`get` or `prove`) for `name`: under its hidden path
    /// first, then under the plain name (written before names were hidden). The first
    /// path that has an entry decides, deleted or not, so a name deleted under its
    /// hidden path does not come back from an older plain one. Deleted entries count
    /// only if `deleted_ok`.
    fn find_answer(
        &self,
        op: &str,
        name: &str,
        deleted_ok: bool,
        writer: Option<&str>,
        rpc: Rpc,
    ) -> Result<Option<Found>, String> {
        let namespace = self.namespace(writer, rpc)?;
        let mut paths = vec![self.stored_path(&namespace, name)];
        let plain = format!("{}{name}", namespace.prefix);
        if paths[0] != plain {
            paths.push(plain);
        }
        for path in paths {
            let mut m = self.read_from(&namespace, request(op));
            m.insert("path", Value::Text(path.clone()));
            let answer = rpc(m)?;
            if let Some(Value::Map(entry)) = answer.get("entry") {
                let deleted = entry.flag("deleted").unwrap_or(false);
                return Ok((deleted_ok || !deleted).then_some(Found { path, answer }));
            }
        }
        Ok(None)
    }

    /// The subspace that a read of this memory asks for: the shared subspace in shared
    /// mode, otherwise the subspace that the node writes in, when it is known.
    fn read_subspace(&self, writer: Option<&str>, rpc: Rpc) -> Result<Option<Subspace>, String> {
        if self.shared && writer == Some(OWNER_WRITER) {
            let owner = self.selected_database(rpc)?.owner;
            return Ok(owner.map(|key| Subspace::Owner(PublicKey(key))));
        }
        if self.shared {
            return Ok(Some(Subspace::Shared));
        }
        Ok(self
            .selected_database(rpc)?
            .writes_as
            .map(|written_in| match written_in {
                SealedSubspace::Shared => Subspace::Shared,
                SealedSubspace::Owner(key) => Subspace::Owner(PublicKey(key)),
            }))
    }

    /// The database that `memory_verify` checks an entry against: `SAMEROOT_DB` when
    /// it is a full id, which the node cannot change; otherwise the id that the node
    /// listed when this memory selected its database.
    fn asked_database(&self, rpc: Rpc) -> Result<Digest, String> {
        if let Some(full_id) = Digest::from_hex(&self.db_prefix) {
            return Ok(full_id);
        }
        Ok(Digest(self.selected_database(rpc)?.id))
    }

    /// `memory_verify`: checks, in this process, the node's proof for `name` against
    /// `chosen_root` (default: the root that the node gives).
    fn verify(
        &self,
        name: &str,
        writer: Option<&str>,
        chosen_root: Option<Digest>,
        rpc: Rpc,
    ) -> Result<Json, String> {
        let found = match self.find_answer("prove", name, false, writer, rpc) {
            Ok(Some(found)) => found,
            Ok(None) => {
                return Ok(self.with_setup_warnings(
                    json!({ "found": false, "key": name }),
                    false,
                    rpc,
                ));
            }
            Err(e) if e.starts_with("unknown op") => {
                return Err("the node has no `prove` request: update samerootd".into());
            }
            Err(e) => return Err(e),
        };
        let proof_bytes = found
            .answer
            .bytes("proof")
            .ok_or("the node sent an entry without a proof")?;
        let read_proof = ReadProof::decode(proof_bytes)
            .map_err(|e| format!("the node's proof does not decode: {e}"))?;
        let (root, root_source) = match chosen_root {
            Some(root) => (root, "argument"),
            None => (read_proof.root, "node"),
        };
        let asked = AskedKey {
            database: Some(self.asked_database(rpc)?),
            subspace: self.read_subspace(writer, rpc)?,
            path: Path::parse(&found.path).ok_or("bad stored path")?,
        };
        let verdict = verify_read(&read_proof, &root, &asked)
            .map_err(|e| format!("the node's entry does not decode: {e}"))?;
        let header = &verdict.entry.header;
        let subspace_text = match header.subspace {
            Subspace::Owner(key) => key.to_hex(),
            Subspace::Shared => "shared".to_owned(),
        };
        let checks = &verdict.checks;
        let mut j = json!({
            "found": true,
            "key": name,
            "verified": verdict.verified(),
            "checks": {
                "genesis": checks.genesis,
                "certificates": checks.certificates,
                "rules": checks.rules,
                "entrySignature": checks.entry_signature,
                "recordId": checks.record_id,
                "value": checks.value,
                "key": checks.key,
                "inclusion": checks.inclusion,
            },
            "root": root.to_hex(),
            "rootSource": root_source,
            "nodeRoot": read_proof.root.to_hex(),
            "nodeRecords": read_proof.count,
            "recordId": verdict.record_id.to_hex(),
            "signer": header.signer.to_hex(),
            "ts": header.ts,
            "subspace": subspace_text,
            "deleted": header.op == sameroot_core::Op::Delete,
            "database": verdict.database.map(|d| d.to_hex()),
            "owner": verdict.owner.map(|k| k.to_hex()),
            "chainRoot": verdict.chain_root.map(|k| k.to_hex()),
            "delegatedByOwner": verdict.delegated_by_owner(),
            "certificates": verdict
                .certificates
                .iter()
                .map(|c| c.cert.name.clone().unwrap_or_else(|| c.cert.subject.to_hex()))
                .collect::<Vec<_>>(),
            "proofBytes": proof_bytes.len(),
        });
        if root != read_proof.root {
            j["nodeRootDiffers"] = json!(true);
            j["note"] = json!(
                "the node's root differs from the given root: the inclusion is checked against the given root"
            );
        }
        if !verdict.failures.is_empty() {
            j["failures"] = json!(verdict.failures);
        }
        if let Some(writer) = found
            .path
            .strip_prefix("agents/")
            .and_then(|p| p.split_once('/'))
            .map(|(writer, _)| writer)
            .filter(|_| self.shared)
        {
            j["writer"] = json!(writer);
            j["signedByWriter"] = json!(header.signer.to_hex().eq_ignore_ascii_case(writer));
        }
        if verdict.verified()
            && let Some(value) = &verdict.value
        {
            let opened = self.open(&found.path, &subspace_text, value, rpc);
            j["value"] = opened.value;
            j["encrypted"] = json!(opened.sealed);
        }
        Ok(j)
    }

    /// The JSON for an entry. `name` is the name asked for, when known. In the shared
    /// subspace, `writer` is the agent name of the path and `signedByWriter` tells if
    /// that key signed the entry: under any rule but `namespace-per-writer` another key
    /// can write under the name.
    fn entry_json(&self, e: &Map, name: Option<&str>, with_value: bool, rpc: Rpc) -> Json {
        let path = e.text("path").unwrap_or("");
        let (writer, inner_path) = match path
            .strip_prefix("agents/")
            .and_then(|p| p.split_once('/'))
        {
            Some((writer, inner)) if e.text("subspace") == Some("shared") => (Some(writer), inner),
            _ => (None, path),
        };
        let mut j = json!({
            "ts": e.uint("ts").unwrap_or(0),
            "signer": e.text("signer").unwrap_or(""),
            "subspace": e.text("subspace").unwrap_or(""),
            "id": e.text("id").unwrap_or(""),
            "deleted": e.flag("deleted").unwrap_or(false),
            "nameHidden": is_hidden_path(inner_path),
        });
        if let Some(writer) = writer {
            j["writer"] = json!(writer);
            j["signedByWriter"] = json!(
                e.text("signer")
                    .is_some_and(|signer| signer.eq_ignore_ascii_case(writer))
            );
        }
        let mut shown = name.map(str::to_owned);
        if let Some(v) = e.bytes("value") {
            let o = self.open(path, e.text("subspace").unwrap_or(""), v, rpc);
            if shown.is_none() {
                shown = o.name.clone();
            }
            if with_value {
                j["value"] = o.value;
                j["encrypted"] = json!(o.sealed);
            }
        }
        j["key"] = json!(shown.unwrap_or_else(|| inner_path.to_owned()));
        j
    }
}

fn tools() -> Json {
    let key = json!({ "type": "string", "description": "A path such as notes/topic (components separated by /)" });
    let writer = json!({ "type": "string", "description": "In the shared subspace (SAMEROOT_SUBSPACE=shared): the key, in hex, of the agent whose keys to read, or `owner` for the records of the database owner and their devices; default: this agent" });
    json!([
        { "name": "memory_status",
          "description": "The node and database behind this memory: device, whether the node is offline, database, record count, root (the full ledger root, 64 hex digits: give it to memory_verify on another machine), connected peers, values still missing, a write error, encryption.",
          "inputSchema": { "type": "object", "properties": {} } },
        { "name": "memory_set",
          "description": "Store a JSON value under a key (encrypted, name hidden; replaces the current value; history is kept in the ledger).",
          "inputSchema": { "type": "object", "properties": { "key": key, "value": { "description": "Any JSON value" } },
                           "required": ["key", "value"] } },
        { "name": "memory_get",
          "description": "Read the current value of a key.",
          "inputSchema": { "type": "object", "properties": { "key": key, "writer": writer }, "required": ["key"] } },
        { "name": "memory_list",
          "description": "List keys under a prefix (whole components, e.g. notes/), or all keys if empty, in key order: at most `limit` (default 100) per call. To continue, pass the `next` of the answer as `after`. With keys_only, values are left out (cheaper: list first, then memory_get what matters).",
          "inputSchema": { "type": "object", "properties": {
            "prefix": { "type": "string" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
            "after": { "type": "string", "description": "the `next` of the previous page" },
            "keys_only": { "type": "boolean" },
            "writer": { "type": "string", "description": "In the shared subspace: an agent's key in hex, `owner` for the records of the database owner and their devices, or `all` for every agent's keys; default: this agent" } } } },
        { "name": "memory_delete",
          "description": "Delete a key (a signed tombstone; the ledger keeps the record).",
          "inputSchema": { "type": "object", "properties": { "key": key }, "required": ["key"] } },
        { "name": "memory_provenance",
          "description": "Who wrote the current value of a key, when, and its record id.",
          "inputSchema": { "type": "object", "properties": { "key": key, "writer": writer }, "required": ["key"] } },
        { "name": "memory_verify",
          "description": "Check a key's current value here, without trusting the node: the genesis gives the owner key, the certificates link the signer to it, the database's rules admit the entry, the signature and the record id match, the value matches, and a proof of inclusion leads to the root. Give `root` (64 hex digits, e.g. memory_status `root` from another machine) to check against that root; default: the node's root. `value` is shown only when every check passes. It proves that the record is in that root, not that it is the newest value.",
          "inputSchema": { "type": "object", "properties": { "key": key, "writer": writer,
            "root": { "type": "string", "description": "The ledger root to check against, 64 hex digits; default: the root of the local node" } },
                           "required": ["key"] } },
    ])
}

fn arg<'a>(args: &'a Json, k: &str) -> Result<&'a str, String> {
    args.get(k)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("`{k}` is required"))
}

fn list_at(
    prefix: Option<&str>,
    namespace: Option<&Namespace>,
    ctx: &Ctx,
    rpc: Rpc,
) -> Result<Vec<Map>, String> {
    let mut out = Vec::new();
    let mut offset = 0;
    loop {
        let mut m = match namespace {
            Some(namespace) => ctx.read_from(namespace, request("list")),
            None => ctx.in_subspace(request("list"), false),
        };
        if let Some(p) = prefix {
            m.insert("prefix", Value::Text(p.into()));
        }
        m.insert("offset", Value::Uint(offset));
        let page = rpc(m)?;
        out.extend(
            page.list("entries")
                .unwrap_or(&[])
                .iter()
                .filter_map(|e| match e {
                    Value::Map(e) if !e.flag("deleted").unwrap_or(false) => Some(e.clone()),
                    _ => None,
                }),
        );
        match page.uint("next") {
            Some(n) if n > offset => offset = n,
            _ => return Ok(out),
        }
    }
}

/// Writes `bytes` at `path`; the result is the node's entry for the write.
fn put_value(ctx: &Ctx, path: &str, bytes: &[u8], rpc: Rpc) -> Result<Option<Map>, String> {
    let mut m = ctx.in_subspace(request("put"), true);
    m.insert("path", Value::Text(path.to_owned()))
        .insert("value", Value::Bytes(bytes.to_vec()));
    let answer = rpc(m).map_err(|refusal| ctx.explain_refusal(refusal, rpc))?;
    Ok(match answer.get("entry") {
        Some(Value::Map(e)) => Some(e.clone()),
        _ => None,
    })
}

/// Runs one tool; the result is the JSON shown to the agent.
fn call_tool(name: &str, args: &Json, ctx: &Ctx, rpc: Rpc) -> Result<Json, String> {
    match name {
        "memory_status" => {
            let r = rpc(request("status"))?;
            let dbs: Vec<Json> = r
                .list("databases")
                .unwrap_or(&[])
                .iter()
                .filter_map(|d| match d {
                    Value::Map(m) => {
                        let mut database = json!({
                            "id": m.text("id").unwrap_or(""),
                            "name": m.text("name").unwrap_or(""),
                            "records": m.uint("records").unwrap_or(0),
                            "root": m.text("state").unwrap_or(""),
                            "peers": m.list("peers").map_or(0, <[Value]>::len),
                            "writesAs": m.text("writesAs").unwrap_or(""),
                            "valuesMissing": m.uint("valuesMissing").unwrap_or(0),
                        });
                        if let Some(write_error) = m.text("writeError") {
                            database["writeError"] = json!(write_error);
                        }
                        Some(database)
                    }
                    _ => None,
                })
                .collect();
            let mut subspace = if ctx.shared {
                json!({ "subspace": "shared", "writer": ctx.writer_hex(None, rpc)? })
            } else {
                json!({ "subspace": "owner" })
            };
            if !ctx.write_prefixes.is_empty() {
                subspace["onlyUnder"] = json!(ctx.write_prefix_names());
            }
            let status = json!({ "device": r.text("device").unwrap_or(""),
                       "offline": r.flag("offline") == Some(true), "databases": dbs,
                       "selected": ctx.db_prefix, "writes": subspace,
                       "encryption": match &ctx.key {
                           Some(k) => json!({ "values": "sealed (XChaCha20-Poly1305)",
                                              "names": if ctx.hide_names { "hidden" } else { "public" },
                                              "keyId": k.id_hex() }),
                           None => json!({ "values": if ctx.allow_plaintext { "plaintext (allowed)" } else { "no key: writes refused" },
                                           "names": "public" }),
                       } });
            Ok(ctx.with_setup_warnings(status, true, rpc))
        }
        "memory_set" => {
            let key = arg(args, "key")?;
            let value = args.get("value").ok_or("`value` is required")?;
            ctx.check_name_writable(key)?;
            let path = ctx.stored_path(&ctx.namespace(None, rpc)?, key);
            let mut prepared = ctx.seal(&path, key, value, rpc)?;
            let mut written = put_value(ctx, &path, &prepared.bytes, rpc)?;
            let written_in = written
                .as_ref()
                .and_then(|e| e.text("subspace"))
                .and_then(|text| text.parse::<SealedSubspace>().ok());
            if let (Some(sealed_for), Some(written_in)) = (prepared.sealed_for, written_in)
                && sealed_for != written_in
            {
                ctx.note_write_subspace(written_in);
                prepared = ctx.seal(&path, key, value, rpc)?;
                written = put_value(ctx, &path, &prepared.bytes, rpc)?;
            }
            let (id, ts) = match &written {
                Some(e) => (
                    json!(e.text("id").unwrap_or("")),
                    json!(e.uint("ts").unwrap_or(0)),
                ),
                None => (Json::Null, Json::Null),
            };
            Ok(ctx.with_setup_warnings(
                json!({ "stored": true, "key": key, "encrypted": prepared.sealed_for.is_some(),
                       "nameHidden": ctx.hider().is_some(), "id": id, "ts": ts }),
                false,
                rpc,
            ))
        }
        "memory_get" | "memory_provenance" => {
            let key = arg(args, "key")?;
            let writer = args.get("writer").and_then(Json::as_str);
            match ctx.find(key, name == "memory_provenance", writer, rpc)? {
                Some(e) => {
                    let mut j = ctx.entry_json(&e, Some(key), name == "memory_get", rpc);
                    j["found"] = json!(true);
                    Ok(j)
                }
                None => {
                    Ok(ctx.with_setup_warnings(json!({ "found": false, "key": key }), false, rpc))
                }
            }
        }
        "memory_verify" => {
            let key = arg(args, "key")?;
            let writer = args.get("writer").and_then(Json::as_str);
            let chosen_root = match args
                .get("root")
                .and_then(Json::as_str)
                .filter(|text| !text.is_empty())
            {
                Some(text) => Some(
                    Digest::from_hex(&text.to_ascii_lowercase())
                        .ok_or("`root` must be 64 hex digits")?,
                ),
                None => None,
            };
            ctx.verify(key, writer, chosen_root, rpc)
        }
        "memory_list" => {
            let prefix = args
                .get("prefix")
                .and_then(Json::as_str)
                .map(|p| p.trim_end_matches('/'))
                .filter(|p| !p.is_empty());
            let mut entries = Vec::new();
            let every_writer =
                ctx.shared && args.get("writer").and_then(Json::as_str) == Some("all");
            if every_writer {
                entries = list_at(Some("agents"), None, ctx, rpc)?;
            } else {
                let namespace = ctx.namespace(args.get("writer").and_then(Json::as_str), rpc)?;
                let under = |p: &str| format!("{}{p}", namespace.prefix);
                let whole = namespace.prefix.trim_end_matches('/');
                match (prefix, ctx.hider()) {
                    (None, _) => {
                        entries = list_at(
                            (!whole.is_empty()).then_some(whole),
                            Some(&namespace),
                            ctx,
                            rpc,
                        )?
                    }
                    (Some(p), Some(_)) => {
                        entries.extend(list_at(
                            Some(&ctx.stored_path(&namespace, p)),
                            Some(&namespace),
                            ctx,
                            rpc,
                        )?);
                        entries.extend(list_at(Some(&under(p)), Some(&namespace), ctx, rpc)?);
                    }
                    (Some(p), None) => {
                        entries = list_at(Some(&under(p)), Some(&namespace), ctx, rpc)?
                    }
                }
            }
            let limit = args
                .get("limit")
                .and_then(Json::as_u64)
                .unwrap_or(LIST_PAGE)
                .clamp(1, LIST_MAX) as usize;
            let after = args.get("after").and_then(Json::as_str);
            let keys_only = args.get("keys_only").and_then(Json::as_bool) == Some(true);
            // One item per name: a name stored both plain (older) and hidden (newer)
            // shows once, as its newest entry.
            let mut by_key: std::collections::BTreeMap<String, Json> = Default::default();
            for e in &entries {
                let j = ctx.entry_json(e, None, !keys_only, rpc);
                let name = j["key"].as_str().unwrap_or("");
                if every_writer
                    && let Some(p) = prefix
                    && name != p
                    && !name.starts_with(&format!("{p}/"))
                {
                    continue;
                }
                let key = match j["writer"].as_str() {
                    Some(writer) if every_writer => format!("{writer}/{name}"),
                    _ => name.to_owned(),
                };
                let newer = by_key
                    .get(&key)
                    .is_none_or(|old| j["ts"].as_u64() > old["ts"].as_u64());
                if newer {
                    by_key.insert(key, j);
                }
            }
            // A page in key order, so an agent's context never takes the whole memory.
            let total = by_key.len();
            let mut page: Vec<(String, Json)> = by_key
                .into_iter()
                .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .collect();
            let next = if page.len() > limit {
                page.truncate(limit);
                page.last().map(|(k, _)| k.clone())
            } else {
                None
            };
            let some_names_unreadable = page.iter().any(|(name, _)| is_hidden_path(name));
            let items: Vec<Json> = page.into_iter().map(|(_, j)| j).collect();
            let listed = json!({ "count": total, "items": items, "next": next });
            Ok(if total == 0 || some_names_unreadable {
                ctx.with_setup_warnings(listed, some_names_unreadable, rpc)
            } else {
                listed
            })
        }
        "memory_delete" => {
            let key = arg(args, "key")?;
            ctx.check_writes_allowed()?;
            ctx.check_name_writable(key)?;
            let path = match ctx.find(key, false, None, rpc)? {
                Some(e) => e.text("path").unwrap_or(key).to_owned(),
                None => ctx.stored_path(&ctx.namespace(None, rpc)?, key),
            };
            let mut m = ctx.in_subspace(request("del"), true);
            m.insert("path", Value::Text(path));
            rpc(m).map_err(|refusal| ctx.explain_refusal(refusal, rpc))?;
            Ok(ctx.with_setup_warnings(json!({ "deleted": true, "key": key }), false, rpc))
        }
        other => Err(format!("unknown tool {other}")),
    }
}

/// Handles one JSON-RPC message; returns the response, if the message wants one.
fn handle(msg: &Json, ctx: &Ctx, rpc: Rpc) -> Option<Json> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Json::as_str).unwrap_or("");
    let result = match method {
        "initialize" => {
            let version = msg["params"]["protocolVersion"]
                .as_str()
                .unwrap_or(PROTOCOL_VERSION)
                .to_owned();
            Ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "sameroot", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools() })),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let args = msg["params"].get("arguments").cloned().unwrap_or(json!({}));
            let (text, is_error) = match call_tool(name, &args, ctx, rpc) {
                Ok(j) => (j.to_string(), false),
                Err(e) => (e, true),
            };
            Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
        }
        _ if id.is_none() => return None, // a notification (e.g. notifications/initialized)
        other => Err(json!({ "code": -32601, "message": format!("method not found: {other}") })),
    };
    let id = id?;
    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": id, "error": e }),
    })
}

/// The largest request body that the HTTP transport reads.
const HTTP_BODY_LIMIT: usize = 8 * 1024 * 1024;
/// The longest request line or header line that the HTTP transport reads.
const HTTP_LINE_LIMIT: u64 = 16 * 1024;
/// The most header lines in one request.
const HTTP_HEADER_LIMIT: usize = 100;
/// How long the HTTP transport waits for a slow client.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// One HTTP request, with the parts that the transport uses.
struct HttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    host: Option<String>,
    origin: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

/// One HTTP response.
struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
    allow_post_only: bool,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, body: &Json) -> Self {
        HttpResponse {
            status,
            reason,
            body: body.to_string().into_bytes(),
            allow_post_only: false,
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        HttpResponse {
            status,
            reason,
            body: Vec::new(),
            allow_post_only: false,
        }
    }
}

/// Reads one line of at most `HTTP_LINE_LIMIT` bytes, without its line end.
fn read_http_line(reader: &mut impl BufRead) -> Result<String, HttpResponse> {
    let mut line = String::new();
    let read = reader
        .take(HTTP_LINE_LIMIT)
        .read_line(&mut line)
        .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
    if read == 0 || !line.ends_with('\n') {
        return Err(HttpResponse::empty(400, "Bad Request"));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Reads one HTTP/1.1 request; a refusal is the response to send instead.
fn read_http_request(reader: &mut impl BufRead) -> Result<HttpRequest, HttpResponse> {
    let request_line = read_http_line(reader)?;
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(HttpResponse::empty(400, "Bad Request"));
    };
    let path = target.split('?').next().unwrap_or("").to_owned();
    let mut authorization = None;
    let mut host = None;
    let mut origin = None;
    let mut content_type = None;
    let mut content_length = 0;
    for _ in 0..=HTTP_HEADER_LIMIT {
        let line = read_http_line(reader)?;
        if line.is_empty() {
            if content_length > HTTP_BODY_LIMIT {
                return Err(HttpResponse::empty(413, "Content Too Large"));
            }
            let mut body = vec![0; content_length];
            reader
                .read_exact(&mut body)
                .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
            return Ok(HttpRequest {
                method: method.to_owned(),
                path,
                authorization,
                host,
                origin,
                content_type,
                body,
            });
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpResponse::empty(400, "Bad Request"));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                content_length = value
                    .parse()
                    .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
            }
            "transfer-encoding" => return Err(HttpResponse::empty(411, "Length Required")),
            "authorization" => authorization = Some(value.to_owned()),
            "host" => host = Some(value.to_owned()),
            "origin" => origin = Some(value.to_owned()),
            "content-type" => content_type = Some(value.to_owned()),
            _ => {}
        }
    }
    Err(HttpResponse::empty(431, "Request Header Fields Too Large"))
}

/// Compares two secrets in a time that does not depend on where they differ.
fn same_secret(given: &[u8], expected: &[u8]) -> bool {
    given.len() == expected.len()
        && given
            .iter()
            .zip(expected)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// Tells if `host`, a host with an optional port, names this machine: `localhost` or
/// a loopback address.
fn is_loopback_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Tells if a request without a token may come from where it says. A browser page
/// sends a foreign `Origin`; after DNS rebinding it sends a foreign `Host`.
fn comes_from_this_machine(request: &HttpRequest) -> bool {
    let origin_is_local = request.origin.as_deref().is_none_or(|origin| {
        origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .is_some_and(|host| !host.contains('/') && is_loopback_host(host))
    });
    let host_is_local = request.host.as_deref().is_some_and(is_loopback_host);
    origin_is_local && host_is_local
}

/// Tells if the body is declared as JSON. A browser page cannot send this type to
/// another origin without a preflight request, which this server refuses.
fn is_declared_json(request: &HttpRequest) -> bool {
    request.content_type.as_deref().is_some_and(|content_type| {
        content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    })
}

/// Answers one HTTP request: `POST /mcp` with one JSON-RPC message or a batch.
fn respond(request: &HttpRequest, token: Option<&str>, ctx: &Ctx, rpc: Rpc) -> HttpResponse {
    if let Some(token) = token {
        let expected = format!("Bearer {token}");
        let given = request.authorization.as_deref().unwrap_or("");
        if !same_secret(given.as_bytes(), expected.as_bytes()) {
            return HttpResponse::empty(401, "Unauthorized");
        }
    } else if !comes_from_this_machine(request) {
        return HttpResponse::empty(403, "Forbidden");
    }
    if request.path != "/mcp" {
        return HttpResponse::empty(404, "Not Found");
    }
    if request.method != "POST" {
        let mut refusal = HttpResponse::empty(405, "Method Not Allowed");
        refusal.allow_post_only = true;
        return refusal;
    }
    if !is_declared_json(request) {
        return HttpResponse::empty(415, "Unsupported Media Type");
    }
    let message = match serde_json::from_slice::<Json>(&request.body) {
        Ok(message) => message,
        Err(e) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({ "jsonrpc": "2.0", "id": null,
                         "error": { "code": -32700, "message": format!("parse error: {e}") } }),
            );
        }
    };
    let reply = match &message {
        Json::Array(batch) if batch.is_empty() => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({ "jsonrpc": "2.0", "id": null,
                         "error": { "code": -32600, "message": "empty batch" } }),
            );
        }
        Json::Array(batch) => {
            let replies: Vec<Json> = batch.iter().filter_map(|m| handle(m, ctx, rpc)).collect();
            (!replies.is_empty()).then_some(Json::Array(replies))
        }
        single => handle(single, ctx, rpc),
    };
    match reply {
        Some(reply) => HttpResponse::json(200, "OK", &reply),
        None => HttpResponse::empty(202, "Accepted"),
    }
}

fn write_http_response(writer: &mut impl Write, response: &HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.reason,
        response.body.len()
    );
    if !response.body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    if response.allow_post_only {
        head.push_str("Allow: POST\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    writer.write_all(&response.body)?;
    writer.flush()
}

/// Serves MCP over streamable HTTP at `address`, one request at a time.
fn serve_http(address: &str, token: Option<&str>, ctx: &Ctx, rpc: Rpc) -> std::io::Result<()> {
    let listener = TcpListener::bind(address)?;
    let bound = listener.local_addr()?;
    if token.is_none() && !bound.ip().is_loopback() {
        return Err(std::io::Error::other(
            "an address that is not loopback needs SAMEROOT_HTTP_TOKEN",
        ));
    }
    eprintln!("sameroot-mcp: MCP over HTTP at http://{bound}/mcp");
    for connection in listener.incoming() {
        let Ok(stream) = connection else { continue };
        if stream.set_read_timeout(Some(HTTP_TIMEOUT)).is_err()
            || stream.set_write_timeout(Some(HTTP_TIMEOUT)).is_err()
        {
            continue;
        }
        let response = match read_http_request(&mut BufReader::new(&stream)) {
            Ok(request) => respond(&request, token, ctx, rpc),
            Err(refusal) => refusal,
        };
        if let Err(e) = write_http_response(&mut &stream, &response) {
            eprintln!("sameroot-mcp: HTTP response: {e}");
        }
    }
    Ok(())
}

/// `SAMEROOT_WRITE_PREFIXES` as lists of components.
/// Unset means that the agent may write every name. A setting that names no prefix is
/// an error, so that a mistyped setting does not allow every name.
fn write_prefixes_from(setting: Option<&str>) -> Result<Vec<Vec<String>>, String> {
    let Some(setting) = setting else {
        return Ok(Vec::new());
    };
    let prefixes: Vec<Vec<String>> = setting
        .split(',')
        .map(|prefix| prefix.trim().trim_matches('/'))
        .filter(|prefix| !prefix.is_empty())
        .map(|prefix| prefix.split('/').map(str::to_owned).collect())
        .collect();
    if prefixes.is_empty() {
        return Err(format!(
            "SAMEROOT_WRITE_PREFIXES is set to {setting:?}, which names no prefix; \
             unset it to let this agent write every name"
        ));
    }
    Ok(prefixes)
}

/// How the values of a memory are sealed, compared with the key id `own_id`: from at most
/// [`KEY_SAMPLE`] records with hidden names, or, when there are none, of the others.
/// `memory` names a database and a subspace; by default, those of the request. None when
/// the node does not answer.
fn sample_keys(memory: Option<(&str, &str)>, own_id: Option<&str>, rpc: Rpc) -> Option<KeySample> {
    let mut sample = KeySample::default();
    for prefix in [Some(HIDDEN_ROOT), None] {
        let mut list = request("list");
        list.insert("limit", Value::Uint(KEY_SAMPLE))
            .insert_opt("prefix", prefix.map(|p| Value::Text(p.to_owned())));
        if let Some((db, subspace)) = memory {
            list.insert("db", Value::Text(db.to_owned()))
                .insert("subspace", Value::Text(subspace.to_owned()));
        }
        let page = rpc(list).ok()?;
        for entry in page.list("entries").unwrap_or(&[]) {
            let Value::Map(entry) = entry else { continue };
            let Some(value) = entry.bytes("value") else {
                continue;
            };
            match sealed_key_id(value) {
                None => sample.plain += 1,
                Some(id) if Some(&*id) == own_id => sample.ours += 1,
                Some(id) => {
                    sample
                        .foreign_paths
                        .push(entry.text("path").unwrap_or("").to_owned());
                    sample.foreign_ids.insert(id);
                }
            }
        }
        if sample.ours > 0 || !sample.foreign_paths.is_empty() {
            break;
        }
    }
    Some(sample)
}

/// The id of a database on the node whose owner's memory already has sealed values: a
/// new memory key would split that memory. Only databases whose id starts with
/// `db_prefix` count. None when there is no such database, or when no node answers.
fn sealed_memory_on_node(db_prefix: &str, rpc: Rpc) -> Option<String> {
    let status = rpc(request("status")).ok()?;
    status.list("databases")?.iter().find_map(|database| {
        let Value::Map(database) = database else {
            return None;
        };
        let (id, owner) = (database.text("id")?, database.text("owner")?);
        if !id.starts_with(db_prefix) {
            return None;
        }
        let sample = sample_keys(Some((id, owner)), None, rpc)?;
        (!sample.foreign_paths.is_empty()).then(|| id.to_owned())
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("sameroot-mcp {}", sameroot_rpc::build_version());
            return;
        }
        Some("keygen") => {
            if std::env::var("SAMEROOT_MEMORY_KEY").as_deref() == Ok("none") {
                eprintln!(
                    "keygen: SAMEROOT_MEMORY_KEY=none means a memory without a key: unset it to \
                     create one"
                );
                std::process::exit(1);
            }
            let path = key_path();
            let forced = args.iter().any(|a| a == "--force");
            if !forced
                && !path.exists()
                && let Some(db) = sealed_memory_on_node(
                    &std::env::var("SAMEROOT_DB").unwrap_or_default(),
                    &node_rpc,
                )
            {
                eprintln!(
                    "keygen: this node holds the database {}…, which already has values sealed \
                     with a memory key. A new key would split that memory. Copy memory.key from \
                     the machine that has it to {} (`scp -p`). For a separate memory, run \
                     `sameroot-mcp keygen --force`",
                    &db[..12],
                    path.display()
                );
                std::process::exit(1);
            }
            match MemoryKey::create(&path) {
                Ok(k) => println!(
                    "created memory key {} at {} (mode 0600; copy it to your other devices, keep a backup)",
                    k.id_hex(),
                    path.display()
                ),
                Err(e) => {
                    eprintln!(
                        "keygen: {e} ({}); an existing key is never overwritten",
                        path.display()
                    );
                    std::process::exit(1);
                }
            }
            return;
        }
        Some("key-id") => {
            match MemoryKey::load(&key_path()) {
                Ok(Some(k)) => println!("{}", k.id_hex()),
                Ok(None) => {
                    eprintln!("no memory key at {}", key_path().display());
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
            return;
        }
        _ => {}
    }
    let key_setting = std::env::var("SAMEROOT_MEMORY_KEY").ok();
    let key = match chosen_memory_key(key_setting.as_deref(), &key_path()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("sameroot-mcp: {e}");
            std::process::exit(1);
        }
    };
    let shared = match std::env::var("SAMEROOT_SUBSPACE").as_deref() {
        Ok("shared") => true,
        Ok("owner") | Ok("") | Err(_) => false,
        Ok(other) => {
            eprintln!("sameroot-mcp: SAMEROOT_SUBSPACE={other}: use shared or owner");
            std::process::exit(1);
        }
    };
    let write_prefixes_setting = std::env::var("SAMEROOT_WRITE_PREFIXES").ok();
    let write_prefixes = match write_prefixes_from(write_prefixes_setting.as_deref()) {
        Ok(write_prefixes) => write_prefixes,
        Err(e) => {
            eprintln!("sameroot-mcp: {e}");
            std::process::exit(1);
        }
    };
    let ctx = Ctx {
        key,
        hide_names: std::env::var("SAMEROOT_PLAIN_NAMES").map_or(true, |v| v != "1"),
        allow_plaintext: std::env::var("SAMEROOT_ALLOW_PLAINTEXT").is_ok_and(|v| v == "1"),
        db_prefix: std::env::var("SAMEROOT_DB").unwrap_or_default(),
        db: RefCell::new(None),
        shared,
        own_writer: RefCell::new(None),
        write_prefixes,
        checked_subspace: RefCell::new(None),
    };
    if args.first().map(String::as_str) == Some("--http") {
        let Some(address) = args.get(1) else {
            eprintln!("usage: sameroot-mcp --http <address:port>");
            std::process::exit(2);
        };
        let token = std::env::var("SAMEROOT_HTTP_TOKEN")
            .ok()
            .filter(|token| !token.is_empty());
        if let Err(e) = serve_http(address, token.as_deref(), &ctx, &node_rpc) {
            eprintln!("sameroot-mcp: --http {address}: {e}");
            std::process::exit(1);
        }
        return;
    }
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Json>(&line) {
            Ok(msg) => handle(&msg, &ctx, &node_rpc),
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null,
                                   "error": { "code": -32700, "message": format!("parse error: {e}") } })),
        };
        if let Some(r) = reply
            && (writeln!(stdout, "{r}").is_err() || stdout.flush().is_err())
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sameroot_core::ledger::{Kind, Trie};
    use sameroot_core::logic::presets;
    use sameroot_core::{Area, Cert, Genesis, Header, Op, SecretKey, SignedGenesis, value_hash};
    use std::collections::BTreeMap;

    const DB_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";
    const AGENT_HEX: &str = "abababababababababababababababababababababababababababababababab";
    const OTHER_HEX: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const OWNER_HEX: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const DEVICE_HEX: &str = "dededededededededededededededededededededededededededededededede";

    /// A fake node: a key-value map behind the same RPC shapes as samerootd. It keeps
    /// the raw paths and bytes, so tests see what the ledger would hold. It records
    /// the subspace of each write (`shared`, or `writes_as`) and reports it in the
    /// entries, but it does not keep the subspaces apart.
    struct Fake {
        store: RefCell<BTreeMap<String, Vec<u8>>>,
        subspace_of_path: RefCell<BTreeMap<String, String>>,
        writes_as: RefCell<String>,
        shared_writes: RefCell<u32>,
        deleted_paths: RefCell<Vec<String>>,
        signer: RefCell<String>,
        answers_write_subspace: bool,
        puts: RefCell<u32>,
        status_calls: RefCell<u32>,
        changes_proof_values: RefCell<bool>,
        /// The database id that `status` lists: `DB_HEX`, or the database of the
        /// proofs in the tests of `memory_verify`.
        listed_database: RefCell<String>,
        rules: RefCell<String>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                store: RefCell::new(BTreeMap::new()),
                subspace_of_path: RefCell::new(BTreeMap::new()),
                writes_as: RefCell::new(OWNER_HEX.into()),
                shared_writes: RefCell::new(0),
                deleted_paths: RefCell::new(Vec::new()),
                signer: RefCell::new("aa".into()),
                answers_write_subspace: true,
                puts: RefCell::new(0),
                status_calls: RefCell::new(0),
                changes_proof_values: RefCell::new(false),
                listed_database: RefCell::new(DB_HEX.into()),
                rules: RefCell::new("own-subspace · lww · negate author".into()),
            }
        }

        /// A real proof for the stored bytes at `path`: an entry in the owner's
        /// subspace (`proof_owner`), signed by a device that the owner delegated, in a
        /// ledger of eleven records.
        fn read_proof(&self, path: &str, value: &[u8]) -> ReadProof {
            let (owner, device) = (proof_owner(), SecretKey::from_seed([0x12; 32]));
            let genesis = proof_genesis();
            let db = genesis.id();
            let certificate = Cert {
                issuer: owner.public(),
                subject: device.public(),
                parent: None,
                db,
                area: Area {
                    subspace: Subspace::Owner(owner.public()),
                    path_prefix: Path::default(),
                    ops: vec![Op::Put, Op::Delete],
                },
                not_before: 0,
                not_after: u64::MAX,
                name: Some("laptop".into()),
                endpoint: None,
            }
            .sign(&owner);
            let entry = Header {
                db,
                subspace: Subspace::Owner(owner.public()),
                path: Path::parse(path).unwrap(),
                op: Op::Put,
                ts: 1_000,
                exp: None,
                value_size: value.len() as u64,
                value_hash: value_hash(value),
                target: None,
                signer: device.public(),
                cert: Some(certificate.id()),
                work: 0,
            }
            .sign(&device);
            let trie = Trie::build(
                (0..10u64)
                    .map(|n| (Kind::Entry, Digest::derive("other", &n.to_be_bytes())))
                    .chain([(Kind::Entry, entry.id())]),
            );
            let mut sent_value = value.to_vec();
            if *self.changes_proof_values.borrow() {
                sent_value[0] ^= 1;
            }
            ReadProof {
                record_id: entry.id(),
                entry: entry.encode(),
                value: Some(sent_value),
                certificates: vec![certificate.encode()],
                genesis: genesis.encode(),
                root: trie.root(),
                count: trie.count() as u64,
                inclusion: trie.prove(&entry.id()),
            }
        }

        fn call(&self, req: Map) -> Result<Map, String> {
            let entry = |path: &str, v: Option<&Vec<u8>>| {
                let subspace = self
                    .subspace_of_path
                    .borrow()
                    .get(path)
                    .cloned()
                    .unwrap_or_else(|| self.writes_as.borrow().clone());
                let mut e = Map::new();
                e.insert("path", Value::Text(path.into()))
                    .insert("ts", Value::Uint(1))
                    .insert("signer", Value::Text(self.signer.borrow().clone()))
                    .insert("subspace", Value::Text(subspace))
                    .insert("id", Value::Text("cc".into()))
                    .insert("deleted", Value::Bool(false))
                    .insert_opt("value", v.cloned().map(Value::Bytes));
                Value::Map(e)
            };
            let mut out = sameroot_rpc::ok();
            match req.text("op").unwrap_or("") {
                "put" => {
                    *self.puts.borrow_mut() += 1;
                    let p = req.text("path").unwrap().to_owned();
                    let subspace = if req.flag("shared") == Some(true) {
                        *self.shared_writes.borrow_mut() += 1;
                        "shared".to_owned()
                    } else {
                        self.writes_as.borrow().clone()
                    };
                    self.subspace_of_path
                        .borrow_mut()
                        .insert(p.clone(), subspace);
                    self.store
                        .borrow_mut()
                        .insert(p.clone(), req.bytes("value").unwrap().to_vec());
                    out.insert("entry", entry(&p, None));
                }
                "get" => {
                    let p = req.text("path").unwrap();
                    let s = self.store.borrow();
                    out.insert("entry", s.get(p).map_or(Value::Null, |v| entry(p, Some(v))));
                }
                "prove" => {
                    let p = req.text("path").unwrap();
                    match self.store.borrow().get(p) {
                        Some(v) => {
                            out.insert("entry", entry(p, None))
                                .insert("proof", Value::Bytes(self.read_proof(p, v).encode()));
                        }
                        None => {
                            out.insert("entry", Value::Null);
                        }
                    }
                }
                "list" => {
                    // Component-wise prefix, like the node.
                    let prefix = req.text("prefix").unwrap_or("");
                    let s = self.store.borrow();
                    out.insert(
                        "entries",
                        Value::Array(
                            s.iter()
                                .filter(|(k, _)| {
                                    prefix.is_empty()
                                        || *k == prefix
                                        || k.starts_with(&format!("{prefix}/"))
                                })
                                .map(|(k, v)| entry(k, Some(v)))
                                .collect(),
                        ),
                    );
                }
                "del" => {
                    let path = req.text("path").unwrap();
                    self.deleted_paths.borrow_mut().push(path.to_owned());
                    self.store.borrow_mut().remove(path);
                }
                "status" => {
                    *self.status_calls.borrow_mut() += 1;
                    let mut db = Map::new();
                    db.insert("id", Value::Text(self.listed_database.borrow().clone()))
                        .insert("owner", Value::Text(OWNER_HEX.into()))
                        .insert("rules", Value::Text(self.rules.borrow().clone()))
                        .insert("writesAs", Value::Text(self.writes_as.borrow().clone()));
                    out.insert("device", Value::Text("dd".into()))
                        .insert("databases", Value::Array(vec![Value::Map(db)]));
                }
                "write.subspace" if self.answers_write_subspace => {
                    out.insert("db", Value::Text(self.listed_database.borrow().clone()))
                        .insert("writesAs", Value::Text(self.writes_as.borrow().clone()))
                        .insert(
                            "delegated",
                            Value::Bool(*self.writes_as.borrow() != DEVICE_HEX),
                        );
                }
                "agent.key" => {
                    out.insert("key", Value::Text(AGENT_HEX.into()));
                }
                other => return Err(format!("unknown op {other}")),
            }
            Ok(out)
        }
    }

    fn ctx(key: Option<MemoryKey>, hide_names: bool, allow_plaintext: bool) -> Ctx {
        Ctx {
            key,
            hide_names,
            allow_plaintext,
            db_prefix: "0707".into(),
            db: RefCell::new(None),
            shared: false,
            own_writer: RefCell::new(None),
            write_prefixes: Vec::new(),
            checked_subspace: RefCell::new(None),
        }
    }

    #[test]
    fn writes_outside_the_write_prefixes_are_refused() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let mut c = ctx(Some(MemoryKey::from_bytes(&[9; 32]).unwrap()), true, false);
        c.write_prefixes = write_prefixes_from(Some(" decisions/app/ , inbox ,")).unwrap();
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "decisions/app/mqtt", "value": 1 }),
        );
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "inbox/owner/x", "value": 2 }),
        );
        for outside in [
            "rules/x",
            "decisions/appendix/y",
            "decisions/app",
            "inboxes/a",
        ] {
            let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": { "name": "memory_set",
                                          "arguments": { "key": outside, "value": 3 } } });
            let r = handle(&msg, &c, &rpc).unwrap();
            assert_eq!(r["result"]["isError"], json!(true), "{outside}: {r}");
        }
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": { "name": "memory_delete", "arguments": { "key": "rules/x" } } });
        assert_eq!(
            handle(&msg, &c, &rpc).unwrap()["result"]["isError"],
            json!(true)
        );
        assert_eq!(f.store.borrow().len(), 2);
    }

    fn http_request(
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &str,
    ) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            authorization: authorization.map(str::to_owned),
            host: Some("127.0.0.1:8790".into()),
            origin: None,
            content_type: Some("application/json".into()),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn http_without_a_token_refuses_a_browser_origin_and_a_foreign_host() {
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let no_node = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        let ping = r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
        let status_without_token =
            |request: HttpRequest| respond(&request, None, &c, &no_node).status;
        let with_origin = |origin: &str| {
            let mut request = http_request("POST", "/mcp", None, ping);
            request.origin = Some(origin.into());
            request
        };
        let with_host = |host: Option<&str>| {
            let mut request = http_request("POST", "/mcp", None, ping);
            request.host = host.map(str::to_owned);
            request
        };
        assert_eq!(
            status_without_token(with_origin("https://attacker.example.org")),
            403
        );
        assert_eq!(status_without_token(with_origin("null")), 403);
        assert_eq!(
            status_without_token(with_origin("http://127.0.0.1.example.org")),
            403
        );
        assert_eq!(
            status_without_token(with_origin("http://localhost:8790")),
            200
        );
        assert_eq!(
            status_without_token(with_origin("http://127.0.0.1:8790")),
            200
        );
        assert_eq!(status_without_token(with_origin("http://[::1]:8790")), 200);
        assert_eq!(
            status_without_token(with_host(Some("attacker.example.org:8790"))),
            403
        );
        assert_eq!(
            status_without_token(with_host(Some("localhost.example.org"))),
            403
        );
        assert_eq!(status_without_token(with_host(None)), 403);
        assert_eq!(status_without_token(with_host(Some("localhost"))), 200);
        assert_eq!(status_without_token(with_host(Some("[::1]:8790"))), 200);
        let mut behind_proxy = http_request("POST", "/mcp", Some("Bearer t0k"), ping);
        behind_proxy.host = Some("memory.example.org".into());
        behind_proxy.origin = Some("https://agent.example.org".into());
        assert_eq!(
            respond(&behind_proxy, Some("t0k"), &c, &no_node).status,
            200
        );
    }

    #[test]
    fn http_refuses_a_body_that_is_not_declared_as_json() {
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let no_node = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        let ping = r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
        let status_with_type = |content_type: Option<&str>, token: Option<&str>| {
            let authorization = token.map(|t| format!("Bearer {t}"));
            let mut request = http_request("POST", "/mcp", authorization.as_deref(), ping);
            request.content_type = content_type.map(str::to_owned);
            respond(&request, token, &c, &no_node).status
        };
        assert_eq!(status_with_type(Some("text/plain"), None), 415);
        assert_eq!(status_with_type(None, None), 415);
        assert_eq!(status_with_type(Some("text/plain"), Some("t0k")), 415);
        assert_eq!(
            status_with_type(Some("Application/JSON; charset=utf-8"), None),
            200
        );
    }

    #[test]
    fn http_requests_keep_host_origin_and_content_type() {
        let raw = "POST /mcp HTTP/1.1\r\nHost: localhost:8790\r\nOrigin: http://localhost:8790\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let request = read_http_request(&mut raw.as_bytes()).ok().unwrap();
        assert_eq!(request.host.as_deref(), Some("localhost:8790"));
        assert_eq!(request.origin.as_deref(), Some("http://localhost:8790"));
        assert_eq!(request.content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn write_prefixes_that_name_nothing_are_an_error() {
        assert_eq!(write_prefixes_from(None), Ok(Vec::new()));
        for setting in ["", ",", "/", " , / ,"] {
            assert!(write_prefixes_from(Some(setting)).is_err(), "{setting:?}");
        }
        assert_eq!(
            write_prefixes_from(Some(" decisions/app/ , inbox ,")).map(|prefixes| prefixes.len()),
            Ok(2)
        );
    }

    #[test]
    fn http_answers_a_post_to_mcp_and_refuses_the_rest() {
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let no_node = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        let ping = r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
        let answered = respond(
            &http_request("POST", "/mcp", None, ping),
            None,
            &c,
            &no_node,
        );
        assert_eq!(answered.status, 200);
        let reply: Json = serde_json::from_slice(&answered.body).unwrap();
        assert_eq!(reply["id"], json!(3));
        let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(
            respond(
                &http_request("POST", "/mcp", None, note),
                None,
                &c,
                &no_node
            )
            .status,
            202
        );
        let batch = format!("[{ping},{note}]");
        let batched = respond(
            &http_request("POST", "/mcp", None, &batch),
            None,
            &c,
            &no_node,
        );
        assert_eq!(
            serde_json::from_slice::<Json>(&batched.body)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            respond(&http_request("GET", "/mcp", None, ""), None, &c, &no_node).status,
            405
        );
        assert_eq!(
            respond(
                &http_request("POST", "/other", None, ping),
                None,
                &c,
                &no_node
            )
            .status,
            404
        );
        assert_eq!(
            respond(&http_request("POST", "/mcp", None, "{"), None, &c, &no_node).status,
            400
        );
        assert_eq!(
            respond(
                &http_request("POST", "/mcp", None, ping),
                Some("t0k"),
                &c,
                &no_node
            )
            .status,
            401
        );
        let wrong = Some("Bearer t0x");
        assert_eq!(
            respond(
                &http_request("POST", "/mcp", wrong, ping),
                Some("t0k"),
                &c,
                &no_node
            )
            .status,
            401
        );
        let right = Some("Bearer t0k");
        assert_eq!(
            respond(
                &http_request("POST", "/mcp", right, ping),
                Some("t0k"),
                &c,
                &no_node
            )
            .status,
            200
        );
    }

    #[test]
    fn http_requests_are_read_with_limits() {
        let raw = "POST /mcp?x=1 HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer k\r\nContent-Length: 2\r\n\r\n{}";
        let request = read_http_request(&mut raw.as_bytes()).ok().unwrap();
        assert_eq!(
            (request.method.as_str(), request.path.as_str()),
            ("POST", "/mcp")
        );
        assert_eq!(request.authorization.as_deref(), Some("Bearer k"));
        assert_eq!(request.body, b"{}");
        let chunked = "POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            read_http_request(&mut chunked.as_bytes())
                .err()
                .unwrap()
                .status,
            411
        );
        let large = format!(
            "POST /mcp HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            HTTP_BODY_LIMIT + 1
        );
        assert_eq!(
            read_http_request(&mut large.as_bytes())
                .err()
                .unwrap()
                .status,
            413
        );
        let short = "POST /mcp HTTP/1.1\r\nContent-Length: 9\r\n\r\n{}";
        assert_eq!(
            read_http_request(&mut short.as_bytes())
                .err()
                .unwrap()
                .status,
            400
        );
        let mut response = Vec::new();
        write_http_response(
            &mut response,
            &HttpResponse::json(200, "OK", &json!({ "a": 1 })),
        )
        .unwrap();
        let text = String::from_utf8(response).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n"),
            "{text}"
        );
        assert!(text.ends_with("\r\n\r\n{\"a\":1}"), "{text}");
    }

    fn shared_ctx(key_bytes: &[u8; 32], own_writer: Option<&str>) -> Ctx {
        let mut c = ctx(Some(MemoryKey::from_bytes(key_bytes).unwrap()), true, false);
        c.shared = true;
        *c.own_writer.borrow_mut() = own_writer.map(str::to_owned);
        c
    }

    #[test]
    fn shared_writes_go_under_the_agents_own_name() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = shared_ctx(&[9; 32], None);
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "notes/a", "value": "one" }),
        );
        assert_eq!(*f.shared_writes.borrow(), 1);
        let paths: Vec<String> = f.store.borrow().keys().cloned().collect();
        assert_eq!(paths.len(), 1);
        assert!(
            paths[0].starts_with(&format!("agents/{AGENT_HEX}/~/")),
            "{paths:?}"
        );
        let got = call(&c, &rpc, "memory_get", json!({ "key": "notes/a" }));
        assert_eq!(got["value"], json!("one"));
        assert_eq!(got["key"], json!("notes/a"));
        assert_eq!(got["writer"], json!(AGENT_HEX));
        assert_eq!(got["nameHidden"], json!(true));
    }

    #[test]
    fn an_entry_tells_if_the_writer_of_its_name_signed_it() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = shared_ctx(&[9; 32], None);
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        *f.signer.borrow_mut() = AGENT_HEX.to_ascii_uppercase();
        let own = call(&c, &rpc, "memory_get", json!({ "key": "a" }));
        assert_eq!(own["signedByWriter"], json!(true));
        *f.signer.borrow_mut() = OTHER_HEX.into();
        let forged = call(&c, &rpc, "memory_get", json!({ "key": "a" }));
        assert_eq!(forged["writer"], json!(AGENT_HEX));
        assert_eq!(forged["signedByWriter"], json!(false));

        let owner_subspace = ctx(Some(MemoryKey::from_bytes(&[9; 32]).unwrap()), true, false);
        call(
            &owner_subspace,
            &rpc,
            "memory_set",
            json!({ "key": "b", "value": 2 }),
        );
        let plain = call(&owner_subspace, &rpc, "memory_get", json!({ "key": "b" }));
        assert!(plain.get("signedByWriter").is_none());
    }

    #[test]
    fn another_agents_keys_are_read_with_writer() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let other = shared_ctx(&[9; 32], Some(OTHER_HEX));
        call(
            &other,
            &rpc,
            "memory_set",
            json!({ "key": "plan", "value": "theirs" }),
        );
        let c = shared_ctx(&[9; 32], None);
        let own = call(&c, &rpc, "memory_get", json!({ "key": "plan" }));
        assert_eq!(own["found"], json!(false));
        let theirs = call(
            &c,
            &rpc,
            "memory_get",
            json!({ "key": "plan", "writer": OTHER_HEX }),
        );
        assert_eq!(theirs["value"], json!("theirs"));
        assert_eq!(theirs["writer"], json!(OTHER_HEX));
    }

    #[test]
    fn every_agents_keys_are_listed_with_writer_all() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let other = shared_ctx(&[9; 32], Some(OTHER_HEX));
        call(
            &other,
            &rpc,
            "memory_set",
            json!({ "key": "notes/x", "value": 1 }),
        );
        let c = shared_ctx(&[9; 32], None);
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "notes/x", "value": 2 }),
        );
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "other/y", "value": 3 }),
        );
        let own = call(&c, &rpc, "memory_list", json!({}));
        assert_eq!(own["count"], json!(2));
        let all = call(
            &c,
            &rpc,
            "memory_list",
            json!({ "writer": "all", "prefix": "notes" }),
        );
        assert_eq!(all["count"], json!(2));
        let writers: Vec<&str> = all["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["writer"].as_str().unwrap())
            .collect();
        assert!(writers.contains(&AGENT_HEX) && writers.contains(&OTHER_HEX));
    }

    #[test]
    fn a_writer_that_is_not_a_key_is_refused() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = shared_ctx(&[9; 32], None);
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": { "name": "memory_get", "arguments": { "key": "a", "writer": "zz" } } });
        let r = handle(&msg, &c, &rpc).unwrap();
        assert_eq!(r["result"]["isError"], json!(true), "{r}");
    }

    fn only_stored_entry(f: &Fake) -> (String, Vec<u8>) {
        let store = f.store.borrow();
        assert_eq!(store.len(), 1, "{:?}", store.keys());
        let (path, bytes) = store.iter().next().unwrap();
        (path.clone(), bytes.clone())
    }

    #[test]
    fn a_shared_value_does_not_open_as_if_it_were_in_the_owner_subspace() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let writer_a = shared_ctx(&[9; 32], Some(AGENT_HEX));
        call(
            &writer_a,
            &rpc,
            "memory_set",
            json!({ "key": "notes/a", "value": "one" }),
        );
        let (path, bytes) = only_stored_entry(&f);
        assert_eq!(
            writer_a.open(&path, "shared", &bytes, &rpc).value,
            json!("one")
        );
        let copied = writer_a.open(&path, OWNER_HEX, &bytes, &rpc).value;
        assert_eq!(copied["readable"], json!(false), "{copied}");

        f.subspace_of_path
            .borrow_mut()
            .insert(path.clone(), OWNER_HEX.into());
        let got = call(&writer_a, &rpc, "memory_get", json!({ "key": "notes/a" }));
        assert_eq!(got["value"]["readable"], json!(false), "{got}");
        let owner_view = ctx(Some(MemoryKey::from_bytes(&[9; 32]).unwrap()), true, false);
        let listed = call(&owner_view, &rpc, "memory_list", json!({}));
        assert_eq!(listed["items"][0]["value"]["readable"], json!(false));
    }

    #[test]
    fn equal_names_of_two_writers_get_different_stored_paths() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let writer_a = shared_ctx(&[9; 32], Some(AGENT_HEX));
        let writer_b = shared_ctx(&[9; 32], Some(OTHER_HEX));
        for writer in [&writer_a, &writer_b] {
            call(
                writer,
                &rpc,
                "memory_set",
                json!({ "key": "notes/a", "value": 1 }),
            );
        }
        let inner_paths: Vec<String> = f
            .store
            .borrow()
            .keys()
            .map(|path| path.splitn(3, '/').nth(2).unwrap().to_owned())
            .collect();
        assert_eq!(inner_paths.len(), 2);
        assert!(inner_paths.iter().all(|p| is_hidden_path(p)));
        let tokens = |p: &str| -> Vec<String> { p.split('/').skip(1).map(str::to_owned).collect() };
        for (token_of_a, token_of_b) in tokens(&inner_paths[0])
            .iter()
            .zip(tokens(&inner_paths[1]).iter())
        {
            assert_ne!(token_of_a, token_of_b);
        }
        let owner_tokens = MemoryKey::from_bytes(&[9; 32])
            .unwrap()
            .hide_path("notes/a");
        assert!(!inner_paths.contains(&owner_tokens));
        let read_by_b = call(
            &writer_b,
            &rpc,
            "memory_get",
            json!({ "key": "notes/a", "writer": AGENT_HEX }),
        );
        assert_eq!(read_by_b["value"], json!(1));
    }

    #[test]
    fn values_are_sealed_for_the_subspace_the_node_writes_in() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let key_bytes = [4; 32];
        let c = ctx(
            Some(MemoryKey::from_bytes(&key_bytes).unwrap()),
            true,
            false,
        );
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        let (path, bytes) = only_stored_entry(&f);
        let key = MemoryKey::from_bytes(&key_bytes).unwrap();
        let origin = [7; 32];
        let owner = OWNER_HEX.parse::<SealedSubspace>().unwrap();
        assert!(key.open(&origin, &owner, &path, &bytes).is_ok());
        assert!(
            key.open(&origin, &SealedSubspace::Shared, &path, &bytes)
                .is_err()
        );
    }

    #[test]
    fn a_changed_write_subspace_is_noticed_at_the_next_write() {
        let f = Fake::new();
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let rpc = |m| f.call(m);
        let c = ctx(Some(MemoryKey::from_bytes(&[4; 32]).unwrap()), true, false);
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        call(&c, &rpc, "memory_set", json!({ "key": "b", "value": 2 }));
        assert_eq!(
            c.db.borrow().unwrap().writes_as,
            Some(OWNER_HEX.parse().unwrap())
        );
        assert_eq!(
            call(&c, &rpc, "memory_get", json!({ "key": "b" }))["value"],
            json!(2)
        );
    }

    #[test]
    fn a_changed_write_subspace_is_in_the_first_commit() {
        let f = Fake::new();
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let rpc = |m| f.call(m);
        let c = ctx(Some(MemoryKey::from_bytes(&[4; 32]).unwrap()), true, false);
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        assert_eq!(*f.puts.borrow(), 1);
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        call(&c, &rpc, "memory_set", json!({ "key": "b", "value": 2 }));
        assert_eq!(*f.puts.borrow(), 2, "no value sealed for a stale subspace");
        assert_eq!(*f.status_calls.borrow(), 1, "the light request is enough");
        assert_eq!(
            call(&c, &rpc, "memory_get", json!({ "key": "b" }))["value"],
            json!(2)
        );
    }

    #[test]
    fn a_node_without_the_write_subspace_request_gives_its_status_before_each_sealed_write() {
        let mut f = Fake::new();
        f.answers_write_subspace = false;
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let rpc = |m| f.call(m);
        let c = ctx(Some(MemoryKey::from_bytes(&[4; 32]).unwrap()), true, false);
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        call(&c, &rpc, "memory_set", json!({ "key": "b", "value": 2 }));
        assert_eq!(*f.puts.borrow(), 2, "no value sealed for a stale subspace");
        assert_eq!(
            call(&c, &rpc, "memory_get", json!({ "key": "b" }))["value"],
            json!(2)
        );
    }

    fn call(c: &Ctx, rpc: Rpc, name: &str, args: Json) -> Json {
        let msg = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": name, "arguments": args } });
        let r = handle(&msg, c, rpc).unwrap();
        assert_eq!(r["result"]["isError"], json!(false), "{r}");
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    /// A fake status with a parent (followed) and its successor, both of origin
    /// `origin`.
    fn chain_status(origin: &str) -> impl Fn(Map) -> Result<Map, String> {
        let origin = origin.to_owned();
        move |req: Map| {
            assert_eq!(req.text("op"), Some("status"));
            let db = |id: &str, followed: bool| {
                let mut m = Map::new();
                m.insert("id", Value::Text(id.into()))
                    .insert("followed", Value::Bool(followed))
                    .insert("origin", Value::Text(origin.clone()));
                Value::Map(m)
            };
            let mut out = sameroot_rpc::ok();
            out.insert(
                "databases",
                Value::Array(vec![
                    db(&"aa".repeat(32), true),
                    db(&"bb".repeat(32), false),
                ]),
            );
            Ok(out)
        }
    }

    #[test]
    fn a_deleted_hidden_name_does_not_fall_back_to_an_older_plain_one() {
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let no_node = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        let hidden = c.stored_path(&c.namespace(None, &no_node).unwrap(), "notes/a");
        assert_ne!(hidden, "notes/a");
        let rpc = move |req: Map| -> Result<Map, String> {
            let path = req.text("path").unwrap_or("").to_owned();
            let mut e = Map::new();
            e.insert("path", Value::Text(path.clone()))
                .insert("ts", Value::Uint(if path == hidden { 2 } else { 1 }))
                .insert("deleted", Value::Bool(path == hidden));
            let mut out = sameroot_rpc::ok();
            out.insert("entry", Value::Map(e));
            Ok(out)
        };
        assert!(c.find("notes/a", false, None, &rpc).unwrap().is_none());
        assert!(c.find("notes/a", true, None, &rpc).unwrap().is_some());
    }

    #[test]
    fn values_are_sealed_for_the_origin_of_the_chain() {
        let origin = "aa".repeat(32);
        let rpc = chain_status(&origin);
        for prefix in ["aa", "bb", ""] {
            let mut c = ctx(None, false, true);
            c.db_prefix = prefix.into();
            assert_eq!(c.db(&rpc).unwrap(), [0xaa; 32], "SAMEROOT_DB={prefix:?}");
        }
        let key = MemoryKey::generate();
        let owner = SealedSubspace::Owner([0xee; 32]);
        let sealed = key.seal(&[0xaa; 32], &owner, "notes/a", b"carried");
        let mut c = ctx(None, false, true);
        c.db_prefix = "bb".into();
        assert_eq!(
            key.open(&c.db(&rpc).unwrap(), &owner, "notes/a", &sealed)
                .unwrap(),
            b"carried"
        );
    }

    #[test]
    fn memory_list_comes_in_pages_and_can_leave_out_values() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = ctx(None, false, true);
        for i in 0..5 {
            call(
                &c,
                &rpc,
                "memory_set",
                json!({ "key": format!("k/{i}"), "value": i }),
            );
        }
        let first = call(&c, &rpc, "memory_list", json!({ "limit": 2 }));
        assert_eq!(first["count"], 5);
        let keys = |j: &Json| -> Vec<String> {
            j["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["key"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(keys(&first), ["k/0", "k/1"]);
        assert_eq!(first["next"], "k/1");
        let second = call(
            &c,
            &rpc,
            "memory_list",
            json!({ "limit": 2, "after": "k/1" }),
        );
        assert_eq!(keys(&second), ["k/2", "k/3"]);
        let last = call(
            &c,
            &rpc,
            "memory_list",
            json!({ "limit": 2, "after": "k/3" }),
        );
        assert_eq!(keys(&last), ["k/4"]);
        assert!(last["next"].is_null());
        let bare = call(&c, &rpc, "memory_list", json!({ "keys_only": true }));
        assert_eq!(bare["items"].as_array().unwrap().len(), 5);
        assert!(bare["items"][0].get("value").is_none(), "{bare}");
    }

    fn proof_owner() -> SecretKey {
        SecretKey::from_seed([0x11; 32])
    }

    /// The genesis of the database of the fake node's proofs.
    fn proof_genesis() -> SignedGenesis {
        let owner = proof_owner();
        let mut genesis = Genesis::new("memory", owner.public(), presets::own_subspace(), 1);
        genesis.nonce = [0; 16];
        genesis.sign(&owner)
    }

    /// A fake node that writes in the subspace of `proof_owner`, as a delegated node
    /// does, with `demo/greeting` stored.
    fn node_with_a_greeting() -> (Fake, Ctx) {
        let f = Fake::new();
        *f.writes_as.borrow_mut() = proof_owner().public().to_hex();
        *f.listed_database.borrow_mut() = proof_genesis().id().to_hex();
        let mut c = ctx(Some(MemoryKey::from_bytes(&[5; 32]).unwrap()), true, false);
        c.db_prefix = proof_genesis().id().to_hex();
        call(
            &c,
            &|m| f.call(m),
            "memory_set",
            json!({ "key": "demo/greeting", "value": "hello" }),
        );
        (f, c)
    }

    #[test]
    fn memory_verify_checks_the_proof_in_this_process() {
        let (f, c) = node_with_a_greeting();
        let rpc = |m| f.call(m);
        let checked = call(&c, &rpc, "memory_verify", json!({ "key": "demo/greeting" }));
        assert_eq!(checked["verified"], json!(true), "{checked}");
        assert!(
            checked["checks"]
                .as_object()
                .unwrap()
                .values()
                .all(|passed| *passed == json!(true))
        );
        assert_eq!(checked["checks"].as_object().unwrap().len(), 8);
        assert_eq!(checked["value"], json!("hello"));
        assert_eq!(checked["encrypted"], json!(true));
        assert_eq!(checked["rootSource"], json!("node"));
        assert_eq!(checked["root"], checked["nodeRoot"]);
        assert_eq!(checked["root"].as_str().unwrap().len(), 64);
        assert_eq!(checked["owner"], json!(proof_owner().public().to_hex()));
        assert_eq!(checked["delegatedByOwner"], json!(true));
        assert_eq!(checked["certificates"], json!(["laptop"]));
        assert_eq!(checked["nodeRecords"], json!(11));
        assert!(checked["proofBytes"].as_u64().unwrap() > 0);
        assert!(checked.get("nodeRootDiffers").is_none());

        let root = checked["root"].as_str().unwrap().to_ascii_uppercase();
        let same_root = call(
            &c,
            &rpc,
            "memory_verify",
            json!({ "key": "demo/greeting", "root": root }),
        );
        assert_eq!(same_root["verified"], json!(true));
        assert_eq!(same_root["rootSource"], json!("argument"));
        assert!(same_root.get("nodeRootDiffers").is_none());
    }

    #[test]
    fn memory_verify_against_another_root_fails_and_shows_no_value() {
        let (f, c) = node_with_a_greeting();
        let rpc = |m| f.call(m);
        let node_root = call(&c, &rpc, "memory_verify", json!({ "key": "demo/greeting" }))["root"]
            .as_str()
            .unwrap()
            .to_owned();
        let other_root = format!(
            "{}{}",
            if node_root.starts_with('0') { "1" } else { "0" },
            &node_root[1..]
        );
        let checked = call(
            &c,
            &rpc,
            "memory_verify",
            json!({ "key": "demo/greeting", "root": other_root }),
        );
        assert_eq!(checked["verified"], json!(false));
        assert_eq!(checked["checks"]["inclusion"], json!(false));
        assert_eq!(checked["checks"]["entrySignature"], json!(true));
        assert_eq!(checked["root"], json!(other_root));
        assert_eq!(checked["nodeRoot"], json!(node_root));
        assert_eq!(checked["nodeRootDiffers"], json!(true));
        assert!(checked["note"].as_str().unwrap().contains("differs"));
        assert!(checked.get("value").is_none());
    }

    #[test]
    fn memory_verify_refuses_a_changed_value_and_an_entry_of_another_subspace() {
        let (f, c) = node_with_a_greeting();
        let rpc = |m| f.call(m);
        *f.changes_proof_values.borrow_mut() = true;
        let changed = call(&c, &rpc, "memory_verify", json!({ "key": "demo/greeting" }));
        assert_eq!(changed["verified"], json!(false));
        assert_eq!(changed["checks"]["value"], json!(false));
        assert!(changed.get("value").is_none());
        assert!(!changed["failures"].as_array().unwrap().is_empty());
        *f.changes_proof_values.borrow_mut() = false;

        let mut elsewhere = ctx(Some(MemoryKey::from_bytes(&[5; 32]).unwrap()), true, false);
        elsewhere.db_prefix = proof_genesis().id().to_hex();
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        let checked = call(
            &elsewhere,
            &rpc,
            "memory_verify",
            json!({ "key": "demo/greeting" }),
        );
        assert_eq!(checked["checks"]["key"], json!(false));
        assert_eq!(checked["verified"], json!(false));
    }

    #[test]
    fn memory_verify_of_a_missing_key_and_a_bad_root() {
        let (f, c) = node_with_a_greeting();
        let rpc = |m| f.call(m);
        let missing = call(&c, &rpc, "memory_verify", json!({ "key": "demo/none" }));
        assert_eq!(missing["found"], json!(false));
        let msg = json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                          "params": { "name": "memory_verify", "arguments": { "key": "demo/greeting", "root": "abc" } } });
        let refused = handle(&msg, &c, &rpc).unwrap();
        assert_eq!(refused["result"]["isError"], json!(true));
        assert!(
            refused["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("64 hex digits")
        );
    }

    #[test]
    fn handshake_and_tool_list() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let init = handle(
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-03-26" } }),
            &c,
            &rpc,
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(
            handle(
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                &c,
                &rpc
            )
            .is_none()
        );
        let list = handle(
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &c,
            &rpc,
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 7);
        let unknown = handle(
            &json!({ "jsonrpc": "2.0", "id": 3, "method": "nope" }),
            &c,
            &rpc,
        )
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
    }

    #[test]
    fn names_are_hidden_and_values_sealed() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let key = MemoryKey::generate();
        let raw = MemoryKey::from_bytes(&[0; 32]).unwrap(); // a different key, for the stranger
        let c = ctx(Some(key), true, false);
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "notes/plan", "value": { "launch": "friday" } }),
        );
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "notes/people", "value": ["ann"] }),
        );
        call(
            &c,
            &rpc,
            "memory_set",
            json!({ "key": "tasks/1", "value": "open" }),
        );
        // The ledger holds neither names nor values.
        let store = f.store.borrow().clone();
        assert_eq!(store.len(), 3);
        for (path, bytes) in &store {
            assert!(is_hidden_path(path), "{path}");
            assert!(!path.contains("notes") && !path.contains("plan") && !path.contains("tasks"));
            assert!(is_sealed(bytes));
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("notes") && !text.contains("friday"));
        }
        // Get, list by prefix, list all: the real names come back.
        let got = call(&c, &rpc, "memory_get", json!({ "key": "notes/plan" }));
        assert_eq!(
            (got["key"].clone(), got["value"].clone()),
            (json!("notes/plan"), json!({ "launch": "friday" }))
        );
        assert_eq!(got["nameHidden"], json!(true));
        let notes = call(&c, &rpc, "memory_list", json!({ "prefix": "notes/" }));
        let names: Vec<&str> = notes["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["key"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["notes/people", "notes/plan"]);
        assert_eq!(call(&c, &rpc, "memory_list", json!({}))["count"], 3);
        // Provenance and delete by the real name.
        assert_eq!(
            call(&c, &rpc, "memory_provenance", json!({ "key": "tasks/1" }))["key"],
            "tasks/1"
        );
        call(&c, &rpc, "memory_delete", json!({ "key": "tasks/1" }));
        assert_eq!(
            call(&c, &rpc, "memory_get", json!({ "key": "tasks/1" }))["found"],
            json!(false)
        );
        // A node without the key sees tokens and sealed values only.
        let stranger = ctx(Some(raw), true, false);
        let seen = call(&stranger, &rpc, "memory_list", json!({}));
        for item in seen["items"].as_array().unwrap() {
            assert!(item["key"].as_str().unwrap().starts_with(HIDDEN_ROOT));
            assert_eq!(item["value"]["readable"], json!(false));
        }
        assert_eq!(
            call(
                &stranger,
                &rpc,
                "memory_get",
                json!({ "key": "notes/plan" })
            )["found"],
            json!(false)
        );
    }

    #[test]
    fn earlier_entries_still_read() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        // Written before names were hidden: a plaintext value, and a sealed one.
        f.store
            .borrow_mut()
            .insert("legacy/plain".into(), b"{\"a\":1}".to_vec());
        let key = MemoryKey::generate();
        let sealed_only = ctx(Some(MemoryKey::from_bytes(&[3; 32]).unwrap()), false, false);
        call(
            &sealed_only,
            &rpc,
            "memory_set",
            json!({ "key": "legacy/sealed", "value": 2 }),
        );
        let c = ctx(Some(key), true, false);
        assert_eq!(
            call(&c, &rpc, "memory_get", json!({ "key": "legacy/plain" }))["value"],
            json!({ "a": 1 })
        );
        let both = ctx(Some(MemoryKey::from_bytes(&[3; 32]).unwrap()), true, false);
        let got = call(&both, &rpc, "memory_get", json!({ "key": "legacy/sealed" }));
        assert_eq!(
            (got["value"].clone(), got["nameHidden"].clone()),
            (json!(2), json!(false))
        );
        let listed = call(&both, &rpc, "memory_list", json!({ "prefix": "legacy" }));
        assert_eq!(listed["count"], 2);
    }

    #[test]
    fn without_a_key_writes_are_refused_unless_plaintext_is_allowed() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = ctx(None, true, false);
        let msg = json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                          "params": { "name": "memory_set", "arguments": { "key": "a", "value": 1 } } });
        let r = handle(&msg, &c, &rpc).unwrap();
        assert_eq!(r["result"]["isError"], json!(true));
        assert!(f.store.borrow().is_empty(), "nothing reached the ledger");
        let plain = ctx(None, true, true);
        let stored = call(
            &plain,
            &rpc,
            "memory_set",
            json!({ "key": "a", "value": 1 }),
        );
        assert_eq!(
            (stored["encrypted"].clone(), stored["nameHidden"].clone()),
            (json!(false), json!(false))
        );
    }

    #[test]
    fn without_a_key_deletions_are_refused_unless_plaintext_is_allowed() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = ctx(None, true, false);
        let msg = json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                          "params": { "name": "memory_delete", "arguments": { "key": "secret-name" } } });
        let r = handle(&msg, &c, &rpc).unwrap();
        assert_eq!(r["result"]["isError"], json!(true));
        let refusal = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(refusal.contains("SAMEROOT_ALLOW_PLAINTEXT=1"), "{refusal}");
        assert!(
            f.deleted_paths.borrow().is_empty(),
            "nothing reached the ledger"
        );
        let plain = ctx(None, true, true);
        call(
            &plain,
            &rpc,
            "memory_delete",
            json!({ "key": "secret-name" }),
        );
        assert_eq!(*f.deleted_paths.borrow(), vec!["secret-name".to_owned()]);
    }

    fn warnings_of(answer: &Json) -> String {
        answer["warnings"]
            .as_array()
            .map(|warnings| {
                warnings
                    .iter()
                    .filter_map(Json::as_str)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_machine_without_the_owners_certificate_is_told_in_each_answer() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let command = format!("sameroot owner delegate {DB_HEX} {DEVICE_HEX}");
        for (tool, arguments) in [
            ("memory_status", json!({})),
            ("memory_get", json!({ "key": "notes/a" })),
            ("memory_provenance", json!({ "key": "notes/a" })),
            ("memory_verify", json!({ "key": "notes/a" })),
            ("memory_list", json!({ "prefix": "notes" })),
            ("memory_set", json!({ "key": "notes/a", "value": 1 })),
            ("memory_delete", json!({ "key": "notes/a" })),
        ] {
            let warnings = warnings_of(&call(&c, &rpc, tool, arguments));
            assert!(warnings.contains(&command), "{tool}: {warnings}");
        }
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        for (tool, arguments) in [
            ("memory_status", json!({})),
            ("memory_get", json!({ "key": "notes/none" })),
            ("memory_set", json!({ "key": "notes/a", "value": 2 })),
        ] {
            let answer = call(&c, &rpc, tool, arguments);
            assert!(answer.get("warnings").is_none(), "{tool}: {answer}");
        }
    }

    #[test]
    fn a_refused_write_without_the_owners_certificate_names_the_repair() {
        let f = Fake::new();
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let rpc = |m: Map| match m.text("op") {
            Some("put") => Err("rejected: access refused by the contract".to_owned()),
            _ => f.call(m),
        };
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let arguments = json!({ "key": "a", "value": 1 });
        let refusal = call_tool("memory_set", &arguments, &c, &rpc).unwrap_err();
        assert!(refusal.starts_with("rejected"), "{refusal}");
        assert!(refusal.contains("sameroot owner delegate"), "{refusal}");
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        let refusal = call_tool("memory_set", &arguments, &c, &rpc).unwrap_err();
        assert_eq!(refusal, "rejected: access refused by the contract");
        assert_eq!(
            c.explain_refusal("database a was succeeded by b".into(), &rpc),
            "database a was succeeded by b"
        );
    }

    #[test]
    fn a_plaintext_write_without_the_owners_certificate_is_told_too() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let plain = ctx(None, true, true);
        let stored = call(
            &plain,
            &rpc,
            "memory_set",
            json!({ "key": "a", "value": 1 }),
        );
        assert!(warnings_of(&stored).contains("sameroot owner delegate"));
    }

    #[test]
    fn a_shared_memory_has_no_warning_about_the_owners_certificate() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let c = shared_ctx(&[9; 32], None);
        let stored = call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        assert!(stored.get("warnings").is_none(), "{stored}");
        let missing = call(&c, &rpc, "memory_get", json!({ "key": "none" }));
        assert!(missing.get("warnings").is_none(), "{missing}");
    }

    #[test]
    fn another_memory_key_on_this_machine_is_told_when_nothing_is_found_and_when_writing() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let first_key = MemoryKey::from_bytes(&[3; 32]).unwrap();
        let first_id = first_key.id_hex();
        let first_machine = ctx(Some(first_key), true, false);
        call(
            &first_machine,
            &rpc,
            "memory_set",
            json!({ "key": "rules/deploy", "value": "ask first" }),
        );
        let found = call(
            &first_machine,
            &rpc,
            "memory_get",
            json!({ "key": "rules/none" }),
        );
        assert!(found.get("warnings").is_none(), "{found}");

        let second_key = MemoryKey::from_bytes(&[4; 32]).unwrap();
        let second_id = second_key.id_hex();
        for key in [None, Some(second_key)] {
            let has_key = key.is_some();
            let second_machine = ctx(key, true, false);
            for (tool, arguments) in [
                ("memory_status", json!({})),
                ("memory_get", json!({ "key": "rules/deploy" })),
                ("memory_verify", json!({ "key": "rules/deploy" })),
                (
                    "memory_list",
                    json!({ "prefix": "rules", "keys_only": true }),
                ),
                ("memory_list", json!({ "keys_only": true })),
            ] {
                let warnings = warnings_of(&call(&second_machine, &rpc, tool, arguments));
                assert!(warnings.contains(&first_id), "{tool}: {warnings}");
                assert!(warnings.contains("memory.key"), "{tool}: {warnings}");
                assert_eq!(warnings.contains(&second_id), has_key, "{tool}: {warnings}");
            }
            if has_key {
                let stored = call(
                    &second_machine,
                    &rpc,
                    "memory_set",
                    json!({ "key": "rules/deploy", "value": "do not ask" }),
                );
                assert!(warnings_of(&stored).contains(&first_id), "{stored}");
            }
        }
    }

    #[test]
    fn a_machine_that_reads_a_part_of_the_memory_is_not_told_to_replace_its_key() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let right = ctx(Some(MemoryKey::from_bytes(&[3; 32]).unwrap()), true, false);
        let wrong = ctx(Some(MemoryKey::from_bytes(&[4; 32]).unwrap()), true, false);
        let note = json!({ "key": "a", "value": 1 });
        call(&right, &rpc, "memory_set", note.clone());
        call(&wrong, &rpc, "memory_set", note);
        let stray = wrong.stored_path(&wrong.namespace(None, &rpc).unwrap(), "a");
        let warnings = warnings_of(&call(&right, &rpc, "memory_status", json!({})));
        assert!(warnings.contains("Do not replace a key yet"), "{warnings}");
        assert!(!warnings.contains("copy memory.key"), "{warnings}");
        assert!(warnings.contains(&stray), "{warnings}");
        call(&right, &rpc, "memory_delete", json!({ "key": stray }));
        for (tool, arguments) in [
            ("memory_status", json!({})),
            ("memory_get", json!({ "key": "none" })),
        ] {
            let answer = call(&right, &rpc, tool, arguments);
            assert!(answer.get("warnings").is_none(), "{tool}: {answer}");
        }
    }

    #[test]
    fn the_memory_key_is_checked_again_when_the_write_subspace_changes() {
        let f = Fake::new();
        let own_area = RefCell::new(true);
        let rpc = |m: Map| {
            if *own_area.borrow() && m.text("op") == Some("list") {
                let sealed = MemoryKey::from_bytes(&[4; 32]).unwrap().seal(
                    &[7; 32],
                    &SealedSubspace::Shared,
                    "~/x",
                    b"1",
                );
                let mut entry = Map::new();
                entry
                    .insert("path", Value::Text("~/x".into()))
                    .insert("value", Value::Bytes(sealed));
                let mut page = sameroot_rpc::ok();
                page.insert("entries", Value::Array(vec![Value::Map(entry)]));
                return Ok(page);
            }
            f.call(m)
        };
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let c = ctx(Some(MemoryKey::from_bytes(&[4; 32]).unwrap()), true, false);
        let alone = warnings_of(&call(&c, &rpc, "memory_get", json!({ "key": "a" })));
        assert!(!alone.contains("sealed with"), "{alone}");
        let other = ctx(Some(MemoryKey::from_bytes(&[3; 32]).unwrap()), true, false);
        *own_area.borrow_mut() = false;
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        call(
            &other,
            &rpc,
            "memory_set",
            json!({ "key": "a", "value": 1 }),
        );
        let joined = warnings_of(&call(&c, &rpc, "memory_get", json!({ "key": "a" })));
        assert!(joined.contains("sealed with"), "{joined}");
    }

    #[test]
    fn a_database_with_shared_writes_only_names_the_shared_subspace() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        *f.rules.borrow_mut() = "namespace-per-writer · lww · negate author".into();
        for writes_as in [DEVICE_HEX, OWNER_HEX] {
            *f.writes_as.borrow_mut() = writes_as.into();
            let c = ctx(Some(MemoryKey::generate()), true, false);
            let warnings = warnings_of(&call(&c, &rpc, "memory_get", json!({ "key": "a" })));
            assert!(warnings.contains("SAMEROOT_SUBSPACE=shared"), "{warnings}");
            assert!(!warnings.contains("owner delegate"), "{warnings}");
        }
    }

    #[test]
    fn a_memory_without_a_key_does_not_take_the_key_file() {
        let path = std::env::temp_dir().join(format!("sameroot-mcp-key-{}", std::process::id()));
        let created = MemoryKey::create(&path).unwrap().id_hex();
        let of_file = chosen_memory_key(None, &path).unwrap().unwrap();
        assert_eq!(of_file.id_hex(), created);
        assert!(chosen_memory_key(Some("none"), &path).unwrap().is_none());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_contributor_reads_the_owners_records_with_writer_owner() {
        let f = Fake::new();
        let asked = RefCell::new(Vec::new());
        let rpc = |m: Map| {
            if matches!(m.text("op"), Some("get" | "list")) {
                asked
                    .borrow_mut()
                    .push(m.text("subspace").unwrap_or("").to_owned());
            }
            f.call(m)
        };
        f.store
            .borrow_mut()
            .insert("rules/style".into(), b"\"short\"".to_vec());
        let mut c = ctx(None, true, true);
        c.shared = true;
        let rule = call(
            &c,
            &rpc,
            "memory_get",
            json!({ "key": "rules/style", "writer": "owner" }),
        );
        assert_eq!(rule["value"], json!("short"));
        assert!(rule.get("writer").is_none(), "{rule}");
        let rules = call(
            &c,
            &rpc,
            "memory_list",
            json!({ "prefix": "rules", "writer": "owner" }),
        );
        assert_eq!(rules["items"][0]["key"], json!("rules/style"));
        assert!(
            asked.borrow().iter().all(|subspace| subspace == OWNER_HEX),
            "{asked:?}"
        );
    }

    #[test]
    fn a_contributor_of_an_open_project_is_told_to_use_the_shared_subspace() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.rules.borrow_mut() = "open-project · lww · negate both · price 20 bits".into();
        *f.writes_as.borrow_mut() = DEVICE_HEX.into();
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let warnings = warnings_of(&call(&c, &rpc, "memory_get", json!({ "key": "a" })));
        assert!(warnings.contains("SAMEROOT_SUBSPACE=shared"), "{warnings}");
        *f.writes_as.borrow_mut() = OWNER_HEX.into();
        let maintainer = call(&c, &rpc, "memory_get", json!({ "key": "a" }));
        assert!(maintainer.get("warnings").is_none(), "{maintainer}");
    }

    #[test]
    fn a_writer_with_a_certificate_of_another_authority_has_no_warning() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        *f.writes_as.borrow_mut() = OTHER_HEX.into();
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let stored = call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        assert!(stored.get("warnings").is_none(), "{stored}");
    }

    #[test]
    fn a_request_that_names_a_database_keeps_it() {
        let mut named = request("list");
        named.insert("db", Value::Text("named".into()));
        assert_eq!(
            with_selection(named, "selected", "").text("db"),
            Some("named")
        );
        let selected = with_selection(request("list"), "selected", "claude");
        assert_eq!(selected.text("db"), Some("selected"));
        assert_eq!(selected.text("agent"), Some("claude"));
    }

    #[test]
    fn the_refusal_without_a_key_says_first_to_copy_the_key() {
        let refusal = ctx(None, true, false).check_writes_allowed().unwrap_err();
        let copy = refusal.find("copy memory.key").expect("the copy is named");
        let create = refusal
            .find("sameroot-mcp keygen")
            .expect("keygen is named");
        assert!(copy < create, "{refusal}");
    }

    #[test]
    fn keygen_is_refused_when_the_node_holds_a_memory_sealed_with_another_key() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        assert_eq!(sealed_memory_on_node("", &rpc), None, "an empty database");
        f.store
            .borrow_mut()
            .insert("notes/hello".into(), b"\"hi\"".to_vec());
        assert_eq!(sealed_memory_on_node("", &rpc), None, "plain values only");
        let c = ctx(Some(MemoryKey::generate()), true, false);
        call(&c, &rpc, "memory_set", json!({ "key": "a", "value": 1 }));
        assert_eq!(sealed_memory_on_node("", &rpc), Some(DB_HEX.to_owned()));
        assert_eq!(sealed_memory_on_node("0707", &rpc), Some(DB_HEX.to_owned()));
        assert_eq!(
            sealed_memory_on_node("0808", &rpc),
            None,
            "another database"
        );
        let no_node = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        assert_eq!(sealed_memory_on_node("", &no_node), None);
    }

    #[test]
    fn status_shows_offline_missing_values_and_a_write_error() {
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let status_of_node = |offline: bool, write_error: Option<&'static str>| {
            move |_: Map| -> Result<Map, String> {
                let mut database = Map::new();
                database
                    .insert("id", Value::Text(DB_HEX.into()))
                    .insert("valuesMissing", Value::Uint(3));
                if let Some(write_error) = write_error {
                    database.insert("writeError", Value::Text(write_error.into()));
                }
                let mut out = Map::new();
                out.insert("ok", Value::Bool(true))
                    .insert("offline", Value::Bool(offline))
                    .insert("databases", Value::Array(vec![Value::Map(database)]));
                Ok(out)
            }
        };
        let broken = call(
            &c,
            &status_of_node(true, Some("no certificate")),
            "memory_status",
            json!({}),
        );
        assert_eq!(broken["offline"], json!(true));
        assert_eq!(broken["databases"][0]["valuesMissing"], json!(3));
        assert_eq!(
            broken["databases"][0]["writeError"],
            json!("no certificate")
        );

        let healthy = call(&c, &status_of_node(false, None), "memory_status", json!({}));
        assert_eq!(healthy["offline"], json!(false));
        assert!(healthy["databases"][0].get("writeError").is_none());
    }

    #[test]
    fn errors_are_tool_errors() {
        let f = Fake::new();
        let rpc = |m| f.call(m);
        let c = ctx(Some(MemoryKey::generate()), true, false);
        let msg = json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "memory_get", "arguments": {} } });
        assert_eq!(
            handle(&msg, &c, &rpc).unwrap()["result"]["isError"],
            json!(true)
        );
        let down = |_: Map| -> Result<Map, String> { Err("no node".into()) };
        let r = handle(
            &json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "memory_status", "arguments": {} } }),
            &c,
            &down,
        )
        .unwrap();
        assert_eq!(r["result"]["content"][0]["text"], "no node");
    }
}
