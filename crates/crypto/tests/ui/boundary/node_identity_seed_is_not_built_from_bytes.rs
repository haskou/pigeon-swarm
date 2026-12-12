// SPDX-License-Identifier: AGPL-3.0-only
// The identity seed is built only by `open_identity_seed` (ADR 0031 section
// 5.5 requirement 1; twin: `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::NodeIdentitySeed;

fn forge() {
    let _ = NodeIdentitySeed::from_bytes([7; 32]);
    let _ = NodeIdentitySeed::new([7; 32]);
    let _ = NodeIdentitySeed::generate();
}

fn main() {
    let _ = forge;
}
