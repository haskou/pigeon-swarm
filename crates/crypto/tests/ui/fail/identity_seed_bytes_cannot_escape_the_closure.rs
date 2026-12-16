// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeIdentitySeed;

// ADR 0031 section 5.5 requirement 1: the 32 bytes borrow the locked block
// only for the call; `R` cannot borrow it, so the seed cannot be kept.
fn keep(seed: NodeIdentitySeed) {
    let _ = seed.with_keypair_bytes(|bytes| bytes);
}

fn main() {
    let _ = keep;
}
