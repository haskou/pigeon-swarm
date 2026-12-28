// SPDX-License-Identifier: AGPL-3.0-only
//! The node key wrappers of this crate wipe on drop, by their real field types
//! (ADR 0031 section 5.6 item 1: a hand-written marker impl is no evidence).
//! Their behaviour is in `tests/it/node_keys.rs`.

use pigeon_crypto_base::secret::Secret;
use pigeon_crypto_primitives::node_keys as primitive;

use super::{NetworkKey, NodeHedgeKey, NodeIdentitySeed, NodeSecret, OperatorKey};
use crate::test_support::assert_zeroize_on_drop;

/// The operator key, the node secret and the node hedge key each wrap the
/// block of the primitive layer and nothing else; the identity seed and the
/// network key are each a locked block of this crate (ADR 0031 section 5.5
/// requirement 1). One pointer wide each: no second field can hold a copy of
/// the bytes.
#[test]
fn every_node_key_wrapper_holds_one_locked_block_that_zeroizes_on_drop() {
    const _: fn(OperatorKey) -> primitive::OperatorKey = |OperatorKey(key)| key;
    const _: fn(NodeSecret) -> primitive::NodeSecret = |NodeSecret(secret)| secret;
    const _: fn(NodeHedgeKey) -> primitive::NodeHedgeKey = |NodeHedgeKey(key)| key;
    const _: fn(NodeIdentitySeed) -> Secret<[u8; 32]> = |NodeIdentitySeed(seed)| seed;
    const _: fn(NetworkKey) -> Secret<[u8; 32]> = |NetworkKey(key)| key;
    assert_zeroize_on_drop::<primitive::OperatorKey>();
    assert_zeroize_on_drop::<primitive::NodeSecret>();
    assert_zeroize_on_drop::<primitive::NodeHedgeKey>();
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
    assert_zeroize_on_drop::<OperatorKey>();
    assert_zeroize_on_drop::<NodeSecret>();
    assert_zeroize_on_drop::<NodeHedgeKey>();
    assert_zeroize_on_drop::<NodeIdentitySeed>();
    assert_zeroize_on_drop::<NetworkKey>();
    assert_eq!(size_of::<OperatorKey>(), size_of::<usize>());
    assert_eq!(size_of::<NodeSecret>(), size_of::<usize>());
    assert_eq!(size_of::<NodeHedgeKey>(), size_of::<usize>());
    assert_eq!(size_of::<NodeIdentitySeed>(), size_of::<usize>());
    assert_eq!(size_of::<NetworkKey>(), size_of::<usize>());
}
