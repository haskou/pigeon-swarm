// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `operator_key_*`, `node_*`, `network_key_*` and
// `identity_seed_bytes_cannot_escape_the_closure` cases (ADR 0031 sections
// 5.1, 5.2, 5.5 and 5.8): each function below is the accepted shape next to a
// refused one, with the same imports, so a case fails for the shape its name
// states and not for an unresolved name.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::node_keys::{
    NetworkKey, NodeHedgeKey, NodeIdentitySeed, NodeInstance, NodeKeyFileError, NodeSecret,
    OperatorKey, SealedNodeFile, draw_operator_key, open_identity_seed, open_network_key,
    open_node_secret, seal_network_key_for_tests, seal_new_identity_seed, seal_new_node_secret,
};
use pigeon_crypto_primitives::random::hedge::HedgeDomain;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::locked_memory::LockedBytes;
use pigeon_proto::identity_records::NetworkId;

fn an_operator_key_comes_from_a_file_block_or_the_draw(
    charter: &NodeCharter,
    block: LockedBytes<32>,
) -> Result<OperatorKey, NodeKeyFileError> {
    let mut drawn = LockedBytes::<32>::zeroed();
    draw_operator_key(charter, &mut drawn);
    OperatorKey::from_file_block(charter, block)
}

fn node_keys_are_sealed_and_opened_with_the_charter(
    charter: &NodeCharter,
    key: &OperatorKey,
    clock: &dyn Clock,
    bytes: &[u8],
) -> Result<NodeHedgeKey, NodeKeyFileError> {
    let instance = NodeInstance::Public;
    let _sealed = seal_new_node_secret(charter, key, &instance, clock);
    let secret: NodeSecret = open_node_secret(charter, key, &instance, bytes)?;
    let _sealed = seal_new_identity_seed(charter, key, &secret, &instance, clock);
    let seed: NodeIdentitySeed = open_identity_seed(charter, key, &instance, bytes)?;
    let _first: u8 = seed.with_keypair_bytes(|block| block[0]);
    Ok(NodeHedgeKey::derive(charter, &secret))
}

fn a_network_key_is_opened_with_the_charter_and_used_once(
    charter: &NodeCharter,
    key: &OperatorKey,
    network: &NetworkId,
    block: LockedBytes<32>,
) -> Result<[u8; 32], NodeKeyFileError> {
    let sealed = seal_network_key_for_tests(charter, key, network, block)?;
    let network_key: NetworkKey = open_network_key(charter, key, network, sealed.as_bytes())?;
    Ok(network_key.with_pnet_key_bytes(|bytes| *bytes))
}

fn a_sealed_file_is_its_bytes(file: &SealedNodeFile) -> usize {
    file.as_bytes().len()
}

fn a_private_instance_takes_a_network_id(network_id: NetworkId) -> String {
    NodeInstance::Private(network_id).locator()
}

fn the_error_is_printable(error: NodeKeyFileError) -> String {
    format!("{error} {error:?}")
}

fn a_hedged_domain_of_hk_still_resolves() -> HedgeDomain {
    HedgeDomain::WrapNonce
}

fn main() {
    let _ = (
        an_operator_key_comes_from_a_file_block_or_the_draw,
        node_keys_are_sealed_and_opened_with_the_charter,
        a_network_key_is_opened_with_the_charter_and_used_once,
        a_sealed_file_is_its_bytes,
        a_private_instance_takes_a_network_id,
        the_error_is_printable,
        a_hedged_domain_of_hk_still_resolves,
    );
}
