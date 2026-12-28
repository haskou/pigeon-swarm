// SPDX-License-Identifier: AGPL-3.0-only
// The network key is consumed by its one use (ADR 0031 section 5.8; twin:
// `node_keys_twins::a_network_key_is_opened_with_the_charter_and_used_once`).
use pigeon_crypto::node_keys::NetworkKey;

fn twice(network_key: NetworkKey) {
    let _ = network_key.with_pnet_key_bytes(|bytes| bytes[0]);
    let _ = network_key.with_pnet_key_bytes(|bytes| bytes[1]);
}

fn main() {
    let _ = twice;
}
