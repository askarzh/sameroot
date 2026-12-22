//! BLAKE3 typed ids (`spec/01-encoding.md`).
//!
//! Every object type hashes with its own BLAKE3 derive-key context, so the id of
//! one type can never be presented as the id of another.

use std::fmt;

/// Derive-key contexts of format 1.
pub mod context {
    /// Signed entry headers.
    pub const ENTRY: &str = "sameroot 1 entry";
    /// Database genesis.
    pub const GENESIS: &str = "sameroot 1 genesis";
    /// Delegation certificates.
    pub const CERT: &str = "sameroot 1 cert";
    /// Certificate voids.
    pub const VOID: &str = "sameroot 1 void";
    /// Succession forwards (design 0004 §8.1).
    pub const FORWARD: &str = "sameroot 1 forward";
    /// The commitment to the next owner key in a genesis (design 0004 §8.1).
    pub const NEXT_OWNER: &str = "sameroot 1 next owner";
}

/// The number of leading zero bits of a digest: the proof of work of a record whose
/// id it is (design 0004 §6).
pub fn work_bits(d: &Digest) -> u32 {
    let mut n = 0;
    for b in d.0 {
        if b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// A 32-byte BLAKE3 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The all-zero digest (used as `valueHash` of deletes).
    pub const ZERO: Digest = Digest([0; 32]);

    /// Hashes `bytes` under a derive-key `context`.
    pub fn derive(context: &str, bytes: &[u8]) -> Digest {
        Digest(blake3::derive_key(context, bytes))
    }

    /// Lowercase hex.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    /// Parses lowercase or uppercase hex.
    pub fn from_hex(s: &str) -> Option<Digest> {
        let bytes = unhex(s)?;
        Some(Digest(bytes.try_into().ok()?))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", &self.to_hex()[..12])
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A nonce with which an object's id has at least `bits` leading zero bits.
/// `encoded_with` gives the canonical bytes of the object with a nonce; it runs only
/// twice, to find where the nonce stands. `None` when `stop` asks to give up; it is
/// asked every few thousand ids.
pub(crate) fn search_nonce(
    context: &str,
    encoded_with: &dyn Fn(u64) -> Vec<u8>,
    bits: u32,
    stop: &dyn Fn() -> bool,
) -> Option<u64> {
    const IDS_BETWEEN_STOP_CHECKS: u64 = 1 << 14;
    const EVERY_BYTE_ONE: u64 = 0x0101_0101_0101_0101;
    let mut encoding = encoded_with(EVERY_BYTE_ONE);
    let nonce_start = encoding
        .iter()
        .zip(&encoded_with(!EVERY_BYTE_ONE))
        .position(|(a, b)| a != b)
        .expect("two nonces have two encodings");
    for nonce in EVERY_BYTE_ONE.. {
        encoding[nonce_start..nonce_start + 8].copy_from_slice(&nonce.to_be_bytes());
        if work_bits(&Digest::derive(context, &encoding)) >= bits {
            return Some(nonce);
        }
        if nonce % IDS_BETWEEN_STOP_CHECKS == 0 && stop() {
            break;
        }
    }
    None
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses hex; `None` on odd length or a non-hex character.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
