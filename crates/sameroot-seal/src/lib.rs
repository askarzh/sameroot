//! Sealed values: application-level encryption on an open platform (vision,
//! principle 8; design 0003 §3).
//!
//! The ledger is readable by every node, so an application that keeps private data
//! seals its values before writing them. A sealed value of version 2 is
//!
//! ```text
//! "SRS2" ‖ key id (8 bytes) ‖ nonce (24 bytes) ‖ XChaCha20-Poly1305 ciphertext and tag
//! ```
//!
//! with associated data
//!
//! ```text
//! "sameroot sealed value 2" ‖ 0x00 ‖ origin id (32) ‖ subspace tag ‖ path
//! ```
//!
//! - The origin is the first database of the succession chain (the caller passes it).
//! - The subspace tag is `0x00` for the shared subspace and `0x01 ‖ key (32)` for the
//!   subspace of an owner key (see [`SealedSubspace`]).
//! - The path is the stored path, as the node shows it.
//!
//! So a sealed value only opens in the chain, the subspace and under the path it was
//! written for. Without the subspace, anybody who can write in another subspace of the
//! chain could copy a sealed value to the same path there, and it would open as if its
//! writer had put it there.
//!
//! Every seal draws a fresh random nonce: equal plaintexts give unrelated ciphertexts,
//! and their hashes say nothing about each other.
//!
//! **Version 1.** Values sealed before version 2 start with `"SRS1"` and have the
//! associated data `"sameroot sealed value 1" ‖ 0x00 ‖ origin id (32) ‖ path`, with no
//! subspace. [`MemoryKey::open`] still opens them, so all stored memory stays readable.
//! [`MemoryKey::seal`] writes version 2 only.
//!
//! The key is 32 random bytes, shared by the owner's devices out of band (a file with
//! mode 0600). Signed headers stay public.
//!
//! **Hidden names.** [`MemoryKey::hide_path`] maps a path to `~/t1/t2/…`, where each
//! token is a keyed BLAKE3 MAC (under a subkey of the memory key) of the component and
//! the tokens before it, 128 bits in lowercase base32. The same name gives the same
//! tokens on every device with the key, so lookups and prefix listings work; without
//! the key the tokens say nothing about the names. They still show the depth of a path
//! and which paths share a parent.
//!
//! **Hidden names for each writer.** [`MemoryKey::hide_path_for_writer`] makes tokens
//! of the same form under a second subkey, with the writer's key as the first input of
//! every MAC. Many agents write in the shared subspace, each under its own prefix. With
//! these tokens, two writers that use the same name get unrelated tokens, so a reader
//! of the ledger cannot see that they used the same name.

use std::io::Write;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

/// Prefix of every sealed value of version 1 (opened, no longer written).
pub const MAGIC_V1: &[u8; 4] = b"SRS1";
/// Prefix of every sealed value of version 2 (the version that [`MemoryKey::seal`]
/// writes).
pub const MAGIC_V2: &[u8; 4] = b"SRS2";
const MAGIC_LEN: usize = 4;
const ID_LEN: usize = 8;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC_LEN + ID_LEN + NONCE_LEN;
const AAD_CONTEXT_V1: &[u8] = b"sameroot sealed value 1\0";
const AAD_CONTEXT_V2: &[u8] = b"sameroot sealed value 2\0";
const SUBSPACE_TAG_SHARED: u8 = 0x00;
const SUBSPACE_TAG_OWNER: u8 = 0x01;
const NAMES_CONTEXT: &str = "sameroot memory names 1";
const WRITER_NAMES_CONTEXT: &str = "sameroot memory names for each writer 1";

/// Why a sealed value didn't open, or a key couldn't be used.
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// Not a sealed value.
    #[error("not a sealed value")]
    NotSealed,
    /// Sealed with another key.
    #[error("sealed with another key ({0})")]
    OtherKey(String),
    /// Wrong database, subspace or path, or tampered bytes.
    #[error("doesn't open: wrong database, subspace or path, or tampered")]
    Corrupt,
    /// The key file is malformed.
    #[error("key file must hold exactly 32 bytes")]
    BadKey,
    /// A subspace is neither `shared` nor a key of 64 hex digits.
    #[error("a subspace is `shared` or a key of 64 hex digits")]
    BadSubspace,
    /// Reading or writing the key file failed.
    #[error("key file: {0}")]
    Io(#[from] std::io::Error),
    /// The key file can be read or written by the group or by others.
    #[error(
        "{} can be read or written by other users (mode {:03o}): run `chmod 600 {}`",
        .path.display(),
        .mode,
        .path.display()
    )]
    OpenToOthers {
        /// The key file.
        path: std::path::PathBuf,
        /// Its permission bits.
        mode: u32,
    },
}

/// The permission bits of the group and of others.
const GROUP_AND_OTHERS_PERMISSIONS: u32 = 0o077;

/// Refuses a key file that the group or others can read or write, as `ssh` refuses a
/// private key. The error names the file and the fix (`chmod 600 <path>`).
pub fn refuse_key_open_to_others(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<(), SealError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & GROUP_AND_OTHERS_PERMISSIONS != 0 {
        return Err(SealError::OpenToOthers {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

/// The subspace a value of version 2 is sealed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedSubspace {
    /// The shared subspace.
    Shared,
    /// The subspace of an owner key.
    Owner([u8; 32]),
}

impl SealedSubspace {
    fn push_tag(&self, associated_data: &mut Vec<u8>) {
        match self {
            SealedSubspace::Shared => associated_data.push(SUBSPACE_TAG_SHARED),
            SealedSubspace::Owner(key) => {
                associated_data.push(SUBSPACE_TAG_OWNER);
                associated_data.extend_from_slice(key);
            }
        }
    }
}

impl std::str::FromStr for SealedSubspace {
    type Err = SealError;

    /// Parses the node's text form: `shared`, or an owner key as 64 hex digits.
    fn from_str(text: &str) -> Result<SealedSubspace, SealError> {
        if text == "shared" {
            return Ok(SealedSubspace::Shared);
        }
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SealError::BadSubspace);
        }
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
                .map_err(|_| SealError::BadSubspace)?;
        }
        Ok(SealedSubspace::Owner(key))
    }
}

/// A memory key: 32 random bytes.
pub struct MemoryKey {
    key: [u8; 32],
}

impl std::fmt::Debug for MemoryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MemoryKey({})", self.id_hex())
    }
}

/// The first component of every hidden path.
pub const HIDDEN_ROOT: &str = "~";

/// Is `path` a hidden path (made by [`MemoryKey::hide_path`] or
/// [`MemoryKey::hide_path_for_writer`])?
pub fn is_hidden_path(path: &str) -> bool {
    path == HIDDEN_ROOT || path.starts_with("~/")
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Is `value` a sealed value (of version 1 or 2)?
pub fn is_sealed(value: &[u8]) -> bool {
    value.len() > HEADER_LEN && (value.starts_with(MAGIC_V1) || value.starts_with(MAGIC_V2))
}

/// The key id a sealed value (of version 1 or 2) names, as hex.
pub fn sealed_key_id(value: &[u8]) -> Option<String> {
    is_sealed(value).then(|| hex(&value[MAGIC_LEN..MAGIC_LEN + ID_LEN]))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn associated_data_v1(origin: &[u8; 32], path: &str) -> Vec<u8> {
    let mut associated_data = Vec::with_capacity(AAD_CONTEXT_V1.len() + 32 + path.len());
    associated_data.extend_from_slice(AAD_CONTEXT_V1);
    associated_data.extend_from_slice(origin);
    associated_data.extend_from_slice(path.as_bytes());
    associated_data
}

fn associated_data_v2(origin: &[u8; 32], subspace: &SealedSubspace, path: &str) -> Vec<u8> {
    let mut associated_data = Vec::with_capacity(AAD_CONTEXT_V2.len() + 65 + path.len());
    associated_data.extend_from_slice(AAD_CONTEXT_V2);
    associated_data.extend_from_slice(origin);
    subspace.push_tag(&mut associated_data);
    associated_data.extend_from_slice(path.as_bytes());
    associated_data
}

fn hidden_path_with(names_key: &[u8; 32], writer: Option<&[u8; 32]>, path: &str) -> String {
    let mut out = String::from(HIDDEN_ROOT);
    for component in path.split('/') {
        let mut mac = blake3::Hasher::new_keyed(names_key);
        if let Some(writer) = writer {
            mac.update(writer);
        }
        mac.update(out.as_bytes());
        mac.update(&[0]);
        mac.update(component.as_bytes());
        out.push('/');
        out.push_str(&base32(&mac.finalize().as_bytes()[..16]));
    }
    out
}

impl MemoryKey {
    /// A new random key.
    pub fn generate() -> MemoryKey {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("operating system random source");
        MemoryKey { key }
    }

    /// A key from its 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<MemoryKey, SealError> {
        Ok(MemoryKey {
            key: bytes.try_into().map_err(|_| SealError::BadKey)?,
        })
    }

    /// Loads the key at `path`, if the file exists. A key file that the group or others
    /// can read or write is refused ([`SealError::OpenToOthers`]).
    pub fn load(path: &Path) -> Result<Option<MemoryKey>, SealError> {
        let mut key_file = match std::fs::File::open(path) {
            Ok(key_file) => key_file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        refuse_key_open_to_others(path, &key_file.metadata()?)?;
        let mut key_bytes = Vec::new();
        std::io::Read::read_to_end(&mut key_file, &mut key_bytes)?;
        MemoryKey::from_bytes(&key_bytes).map(Some)
    }

    /// Creates a new key file at `path` (mode 0600); fails if it exists.
    pub fn create(path: &Path) -> Result<MemoryKey, SealError> {
        use std::os::unix::fs::OpenOptionsExt;
        let key = MemoryKey::generate();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&key.key)?;
        f.sync_all()?;
        Ok(key)
    }

    /// The key's id: the first 8 bytes of BLAKE3-derive("sameroot memory key id", key).
    pub fn id(&self) -> [u8; ID_LEN] {
        let d = blake3::derive_key("sameroot memory key id", &self.key);
        d[..ID_LEN].try_into().expect("8 bytes")
    }

    /// The key's id as hex.
    pub fn id_hex(&self) -> String {
        hex(&self.id())
    }

    /// The hidden form of a path: `~` followed by one token per component.
    pub fn hide_path(&self, path: &str) -> String {
        hidden_path_with(&blake3::derive_key(NAMES_CONTEXT, &self.key), None, path)
    }

    /// The hidden form of a path that `writer` keeps under its own prefix: `~`
    /// followed by one token per component, as [`MemoryKey::hide_path`], but under
    /// another subkey and with `writer` as the first input of every MAC. Equal names
    /// of two writers give unrelated tokens.
    pub fn hide_path_for_writer(&self, writer: &[u8; 32], path: &str) -> String {
        hidden_path_with(
            &blake3::derive_key(WRITER_NAMES_CONTEXT, &self.key),
            Some(writer),
            path,
        )
    }

    /// Seals `plaintext` (version 2) for `path` in `subspace` of the succession chain
    /// whose first database is `origin`.
    pub fn seal(
        &self,
        origin: &[u8; 32],
        subspace: &SealedSubspace,
        path: &str,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).expect("operating system random source");
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        let associated_data = associated_data_v2(origin, subspace, path);
        let ciphertext = cipher
            .encrypt(
                &XNonce::try_from(&nonce[..]).expect("24 bytes"),
                Payload {
                    msg: plaintext,
                    aad: &associated_data,
                },
            )
            .expect("encryption of an in-memory buffer");
        let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC_V2);
        out.extend_from_slice(&self.id());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// Opens a sealed value found at `path` in `subspace` of the succession chain whose
    /// first database is `origin`. A value of version 1 has no subspace in its
    /// associated data, so `subspace` does not apply to it.
    pub fn open(
        &self,
        origin: &[u8; 32],
        subspace: &SealedSubspace,
        path: &str,
        sealed: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if !is_sealed(sealed) {
            return Err(SealError::NotSealed);
        }
        let key_id = &sealed[MAGIC_LEN..MAGIC_LEN + ID_LEN];
        if key_id != self.id() {
            return Err(SealError::OtherKey(hex(key_id)));
        }
        let associated_data = if sealed.starts_with(MAGIC_V1) {
            associated_data_v1(origin, path)
        } else {
            associated_data_v2(origin, subspace, path)
        };
        let nonce = XNonce::try_from(&sealed[MAGIC_LEN + ID_LEN..HEADER_LEN])
            .map_err(|_| SealError::Corrupt)?;
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed[HEADER_LEN..],
                    aad: &associated_data,
                },
            )
            .map_err(|_| SealError::Corrupt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: [u8; 32] = [7; 32];
    const OWNER: SealedSubspace = SealedSubspace::Owner([5; 32]);

    fn seal_version_1(key: &MemoryKey, origin: &[u8; 32], path: &str, plaintext: &[u8]) -> Vec<u8> {
        let nonce = [9u8; NONCE_LEN];
        let ciphertext = XChaCha20Poly1305::new((&key.key).into())
            .encrypt(
                &XNonce::try_from(&nonce[..]).unwrap(),
                Payload {
                    msg: plaintext,
                    aad: &associated_data_v1(origin, path),
                },
            )
            .unwrap();
        [&MAGIC_V1[..], &key.id(), &nonce, &ciphertext].concat()
    }

    #[test]
    fn roundtrip_and_binding() {
        let k = MemoryKey::generate();
        let s = k.seal(&DB, &OWNER, "notes/a", b"secret");
        assert!(is_sealed(&s));
        assert!(s.starts_with(MAGIC_V2));
        assert_eq!(sealed_key_id(&s), Some(k.id_hex()));
        assert_eq!(k.open(&DB, &OWNER, "notes/a", &s).unwrap(), b"secret");
        assert!(matches!(
            k.open(&DB, &OWNER, "notes/b", &s),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            k.open(&[8; 32], &OWNER, "notes/a", &s),
            Err(SealError::Corrupt)
        ));
        let mut tampered = s.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            k.open(&DB, &OWNER, "notes/a", &tampered),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            MemoryKey::generate().open(&DB, &OWNER, "notes/a", &s),
            Err(SealError::OtherKey(_))
        ));
        assert!(!is_sealed(b"{\"plain\":true}"));
        assert!(matches!(
            k.open(&DB, &OWNER, "notes/a", b"plain"),
            Err(SealError::NotSealed)
        ));
    }

    #[test]
    fn a_value_of_version_2_opens_only_in_its_subspace() {
        let k = MemoryKey::generate();
        let in_owner = k.seal(&DB, &OWNER, "agents/x/~/t", b"owner");
        let in_shared = k.seal(&DB, &SealedSubspace::Shared, "agents/x/~/t", b"shared");
        for other in [SealedSubspace::Shared, SealedSubspace::Owner([6; 32])] {
            assert!(matches!(
                k.open(&DB, &other, "agents/x/~/t", &in_owner),
                Err(SealError::Corrupt)
            ));
        }
        assert!(matches!(
            k.open(&DB, &OWNER, "agents/x/~/t", &in_shared),
            Err(SealError::Corrupt)
        ));
        assert_eq!(
            k.open(&DB, &SealedSubspace::Shared, "agents/x/~/t", &in_shared)
                .unwrap(),
            b"shared"
        );
    }

    #[test]
    fn a_value_of_version_1_still_opens_in_every_subspace() {
        let k = MemoryKey::generate();
        let old = seal_version_1(&k, &DB, "notes/a", b"old");
        assert!(is_sealed(&old));
        assert_eq!(sealed_key_id(&old), Some(k.id_hex()));
        for subspace in [OWNER, SealedSubspace::Shared] {
            assert_eq!(k.open(&DB, &subspace, "notes/a", &old).unwrap(), b"old");
        }
        assert!(matches!(
            k.open(&DB, &OWNER, "notes/b", &old),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            k.open(&[8; 32], &OWNER, "notes/a", &old),
            Err(SealError::Corrupt)
        ));
    }

    #[test]
    fn subspaces_parse_from_the_text_of_the_node() {
        assert_eq!(
            "shared".parse::<SealedSubspace>().unwrap(),
            SealedSubspace::Shared
        );
        assert_eq!(
            "0A".repeat(32).parse::<SealedSubspace>().unwrap(),
            SealedSubspace::Owner([10; 32])
        );
        for bad in [
            "",
            "owner",
            "Shared",
            &"0a".repeat(31),
            &"zz".repeat(32),
            "é",
        ] {
            assert!(
                matches!(bad.parse::<SealedSubspace>(), Err(SealError::BadSubspace)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn hidden_paths() {
        let k = MemoryKey::generate();
        let a = k.hide_path("notes/topic");
        assert!(is_hidden_path(&a));
        assert!(!a.contains("notes") && !a.contains("topic"));
        assert_eq!(a.split('/').count(), 3);
        assert!(a.split('/').skip(1).all(|t| t.len() == 26));
        assert_eq!(a, k.hide_path("notes/topic"));
        assert!(a.starts_with(&(k.hide_path("notes") + "/")));
        assert_ne!(a, k.hide_path("notes/other"));
        assert_ne!(k.hide_path("topic").split('/').nth(1), a.split('/').nth(2));
        assert_ne!(MemoryKey::generate().hide_path("notes/topic"), a);
        assert!(!is_hidden_path("notes/~"));
        assert_eq!(base32(&[0xff; 16]).len(), 26);
    }

    #[test]
    fn hidden_paths_for_each_writer() {
        let k = MemoryKey::generate();
        let (writer_a, writer_b) = ([0xab; 32], [0xcd; 32]);
        let of_a = k.hide_path_for_writer(&writer_a, "notes/topic");
        let of_b = k.hide_path_for_writer(&writer_b, "notes/topic");
        assert!(is_hidden_path(&of_a));
        assert_eq!(of_a.split('/').count(), 3);
        assert!(of_a.split('/').skip(1).all(|t| t.len() == 26));
        assert_eq!(of_a, k.hide_path_for_writer(&writer_a, "notes/topic"));
        for (token_of_a, token_of_b) in of_a.split('/').zip(of_b.split('/')).skip(1) {
            assert_ne!(token_of_a, token_of_b);
        }
        assert!(of_a.starts_with(&(k.hide_path_for_writer(&writer_a, "notes") + "/")));
        assert_ne!(of_a, k.hide_path("notes/topic"));
        assert_ne!(
            of_a.split('/').nth(1),
            k.hide_path("notes/topic").split('/').nth(1)
        );
        assert_ne!(
            MemoryKey::generate().hide_path_for_writer(&writer_a, "notes/topic"),
            of_a
        );
    }

    #[test]
    fn equal_plaintexts_seal_differently() {
        let k = MemoryKey::generate();
        assert_ne!(
            k.seal(&DB, &OWNER, "p", b"same"),
            k.seal(&DB, &OWNER, "p", b"same")
        );
    }

    #[test]
    fn key_files() {
        let dir = std::env::temp_dir().join(format!("sameroot-seal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memory.key");
        assert!(MemoryKey::load(&path).unwrap().is_none());
        let k = MemoryKey::create(&path).unwrap();
        assert!(MemoryKey::create(&path).is_err(), "never overwrites a key");
        let again = MemoryKey::load(&path).unwrap().unwrap();
        assert_eq!(k.id(), again.id());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&path, b"short").unwrap();
        assert!(matches!(MemoryKey::load(&path), Err(SealError::BadKey)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_file_open_to_other_users_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sameroot-seal-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memory.key");
        let created = MemoryKey::create(&path).unwrap();
        for open_mode in [0o640, 0o604, 0o620, 0o644, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(open_mode)).unwrap();
            let refusal = MemoryKey::load(&path).unwrap_err();
            assert!(
                matches!(refusal, SealError::OpenToOthers { mode, .. } if mode == open_mode),
                "{open_mode:o}: {refusal}"
            );
            let message = refusal.to_string();
            assert!(message.contains(&path.display().to_string()), "{message}");
            assert!(
                message.contains(&format!("chmod 600 {}", path.display())),
                "{message}"
            );
        }
        for owner_only_mode in [0o600, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(owner_only_mode))
                .unwrap();
            assert_eq!(
                MemoryKey::load(&path).unwrap().unwrap().id(),
                created.id(),
                "{owner_only_mode:o}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
