//! Measures how long the proof of work of a record takes on this machine.
//!
//! The time of one record is luck, so a few records at a high price tell little. This
//! measures many records at a low price, and each bit more doubles their mean time.

use sameroot_core::{Digest, Header, Op, Path, SecretKey, Subspace};
use std::time::Instant;

const MEASURED_BITS: u32 = 12;
const MEASURED_RECORDS: u64 = 4096;

fn main() {
    let signer = SecretKey::from_seed([3; 32]).public();
    let start = Instant::now();
    for record in 0..MEASURED_RECORDS {
        let mut header = Header {
            db: Digest([1; 32]),
            subspace: Subspace::Shared,
            path: Path::from_strs(["agents", &"a".repeat(64), "notes", "x"]),
            op: Op::Put,
            ts: 1_700_000_000_000 + record,
            exp: None,
            value_size: 100,
            value_hash: Digest([2; 32]),
            target: None,
            signer,
            cert: None,
            work: 0,
        };
        header.search_work(MEASURED_BITS, &|| false);
    }
    let measured_mean = start.elapsed().as_secs_f64() / MEASURED_RECORDS as f64;
    println!("From {MEASURED_RECORDS} records of {MEASURED_BITS} bits, on one core:");
    for bits in [16, 20, 22, 24] {
        let mean = measured_mean * f64::from(1u32 << (bits - MEASURED_BITS));
        let median = mean * std::f64::consts::LN_2;
        println!("{bits} bits: mean {mean:.2} s per record, half take less than {median:.2} s");
    }
}
