// SPDX-License-Identifier: AGPL-3.0-only
// The node secret is built only by `open_node_secret` (ADR 0031 section 5.5;
// twin: `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::NodeSecret;

fn forge() {
    let _ = NodeSecret::from_bytes([7; 32]);
    let _ = NodeSecret::new([7; 32]);
}

fn main() {
    let _ = forge;
}
