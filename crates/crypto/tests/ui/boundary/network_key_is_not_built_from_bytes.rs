// SPDX-License-Identifier: AGPL-3.0-only
// The network key is built only by `open_network_key`, from its sealed file
// (ADR 0031 section 5.8; twin:
// `node_keys_twins::a_network_key_is_opened_with_the_charter_and_used_once`).
use pigeon_crypto::node_keys::NetworkKey;

fn forge() {
    let _ = NetworkKey::from_bytes([7; 32]);
    let _ = NetworkKey::new([7; 32]);
    let _ = NetworkKey::generate();
}

fn main() {
    let _ = forge;
}
