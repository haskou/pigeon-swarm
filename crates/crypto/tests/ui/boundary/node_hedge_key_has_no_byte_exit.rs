// SPDX-License-Identifier: AGPL-3.0-only
// The node hedge key has no byte exit (ADR 0013 row 11; twin:
// `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::NodeHedgeKey;

fn read(hedge_key: &NodeHedgeKey) {
    let _ = hedge_key.expose();
    let _ = hedge_key.as_bytes();
    let _ = hedge_key.to_bytes();
}

fn main() {
    let _ = read;
}
