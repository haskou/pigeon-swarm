// SPDX-License-Identifier: AGPL-3.0-only
//! The node key blocks of this layer are locked secrets that wipe on drop, by
//! their real field types (ADR 0031 section 5.6 item 1: a hand-written marker
//! impl is no evidence). Their behaviour is in `tests/node_keys.rs`.

use pigeon_crypto_base::secret::Secret;

use super::{NodeHedgeKey, NodeSecret, OperatorKey};
use crate::test_support::assert_zeroize_on_drop;

/// Each type is one `Secret<[u8; 32]>` and nothing else: the destructuring
/// names the field type, and the width of one pointer leaves no room for a
/// second field (a stack copy of the bytes, an AES key, a cached hedge key).
#[test]
fn every_node_key_block_is_one_locked_secret_that_zeroizes_on_drop() {
    const _: fn(OperatorKey) -> Secret<[u8; 32]> = |OperatorKey(secret)| secret;
    const _: fn(NodeSecret) -> Secret<[u8; 32]> = |NodeSecret(secret)| secret;
    const _: fn(NodeHedgeKey) -> Secret<[u8; 32]> = |NodeHedgeKey(secret)| secret;
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
    assert_zeroize_on_drop::<OperatorKey>();
    assert_zeroize_on_drop::<NodeSecret>();
    assert_zeroize_on_drop::<NodeHedgeKey>();
    assert_eq!(size_of::<OperatorKey>(), size_of::<usize>());
    assert_eq!(size_of::<NodeSecret>(), size_of::<usize>());
    assert_eq!(size_of::<NodeHedgeKey>(), size_of::<usize>());
}
