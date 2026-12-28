// SPDX-License-Identifier: AGPL-3.0-only
// No node key type is made by `From`, `TryFrom` or `Default` (ADR 0031
// sections 5.1, 5.5 and 5.8; twin: `node_keys_twins::an_operator_key_comes_from_a_file_block_or_the_draw`).
use pigeon_crypto::node_keys::{
    NetworkKey, NodeHedgeKey, NodeIdentitySeed, NodeSecret, OperatorKey,
};
use pigeon_platform::locked_memory::LockedBytes;

fn from_array<T: From<[u8; 32]>>() {}
fn from_block<T: From<LockedBytes<32>>>() {}
fn try_from_slice<T: for<'a> TryFrom<&'a [u8]>>() {}
fn default<T: Default>() {}

fn main() {
    from_array::<OperatorKey>();
    from_block::<OperatorKey>();
    try_from_slice::<OperatorKey>();
    default::<OperatorKey>();
    from_array::<NodeSecret>();
    try_from_slice::<NodeSecret>();
    default::<NodeSecret>();
    from_array::<NodeIdentitySeed>();
    try_from_slice::<NodeIdentitySeed>();
    default::<NodeIdentitySeed>();
    from_array::<NodeHedgeKey>();
    default::<NodeHedgeKey>();
    from_array::<NetworkKey>();
    from_block::<NetworkKey>();
    try_from_slice::<NetworkKey>();
    default::<NetworkKey>();
}
