//! Measures how long the proof of work of a record takes on this machine.

use sameroot_core::{Digest, Header, Op, Path, SecretKey, Subspace};
use std::time::Instant;

fn main() {
    for bits in [16, 20, 22] {
        let rounds = 10;
        let start = Instant::now();
        for round in 0..rounds {
            let mut header = Header {
                db: Digest([1; 32]),
                subspace: Subspace::Shared,
                path: Path::from_strs(["agents", &"a".repeat(64), "notes", "x"]),
                op: Op::Put,
                ts: 1_700_000_000_000 + round,
                exp: None,
                value_size: 100,
                value_hash: Digest([2; 32]),
                target: None,
                signer: SecretKey::from_seed([3; 32]).public(),
                cert: None,
                work: 0,
            };
            header.search_work(bits, &|| false);
        }
        println!(
            "{bits} bits: {:.2} s per record, mean of {rounds}",
            start.elapsed().as_secs_f64() / rounds as f64
        );
    }
}
