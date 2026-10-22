// SPDX-License-Identifier: AGPL-3.0-only
use sha2::{Digest, Sha256};

fn main() {
    let d = Sha256::digest(b"pigeon-dev-selftest");
    println!("selftest ok {:02x}{:02x}", d[0], d[1]);
}
