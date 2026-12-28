// SPDX-License-Identifier: AGPL-3.0-only
// Every node key function that draws, builds, seals or opens takes the node
// charter (ADR 0031 sections 5.1 and 5.8, ADR 0013 rows 11, 39, 40 and 44); a call
// without it does not compile (twin:
// `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::clock::Clock;
use pigeon_crypto::node_keys::{
    NodeHedgeKey, NodeInstance, NodeSecret, OperatorKey, draw_operator_key, open_identity_seed,
    open_network_key, open_node_secret, seal_network_key_for_tests, seal_new_identity_seed,
    seal_new_node_secret,
};
use pigeon_platform::locked_memory::LockedBytes;
use pigeon_proto::identity_records::NetworkId;

fn without_charter(
    key: &OperatorKey,
    secret: &NodeSecret,
    instance: &NodeInstance,
    network: &NetworkId,
    clock: &dyn Clock,
    bytes: &[u8],
) {
    let mut block = LockedBytes::<32>::zeroed();
    draw_operator_key(&mut block);
    let _ = OperatorKey::from_file_block(LockedBytes::<32>::zeroed());
    let _ = seal_new_node_secret(key, instance, clock);
    let _ = seal_new_identity_seed(key, secret, instance, clock);
    let _ = open_node_secret(key, instance, bytes);
    let _ = open_identity_seed(key, instance, bytes);
    let _ = NodeHedgeKey::derive(secret);
    let _ = open_network_key(key, network, bytes);
    let _ = seal_network_key_for_tests(key, network, LockedBytes::<32>::zeroed());
}

fn main() {
    let _ = without_charter;
}
