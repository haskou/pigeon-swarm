// SPDX-License-Identifier: AGPL-3.0-only
// No field of a node key type is reachable (ADR 0031 sections 5.1, 5.5 and 5.8;
// twin: `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::{
    NetworkKey, NodeHedgeKey, NodeIdentitySeed, NodeSecret, OperatorKey,
};

fn reach(
    key: &OperatorKey,
    secret: &NodeSecret,
    seed: &NodeIdentitySeed,
    hedge: &NodeHedgeKey,
    network_key: &NetworkKey,
) {
    let _ = &key.0;
    let _ = &secret.0;
    let _ = &seed.0;
    let _ = &hedge.0;
    let _ = &network_key.0;
}

fn main() {
    let _ = reach;
}
