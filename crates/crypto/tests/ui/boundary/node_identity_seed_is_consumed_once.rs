// SPDX-License-Identifier: AGPL-3.0-only
// The identity seed is consumed by its one use (ADR 0031 section 5.5
// requirement 1; twin: `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::NodeIdentitySeed;

fn twice(seed: NodeIdentitySeed) {
    let _ = seed.with_keypair_bytes(|bytes| bytes[0]);
    let _ = seed.with_keypair_bytes(|bytes| bytes[1]);
}

fn main() {
    let _ = twice;
}
