// SPDX-License-Identifier: AGPL-3.0-only
//! The BLAKE3 tree in blocks: the hash of one block, the join of two neighbours
//! and the way from a block to the root (ADR 0009 section 2.1).
//!
//! `blake3::hazmat` computes every hash. Its rules are kept by the callers: a
//! block starts at a multiple of its size, which is a power of two of at least
//! 1 KiB, it is never empty, and only the last block is shorter. The functions
//! take plain numbers, so the tests can cut the official BLAKE3 vectors into
//! blocks below 64 KiB.

use blake3::hazmat::{HasherExt as _, Mode, merge_subtrees_non_root, merge_subtrees_root};
use pigeon_proto::object_manifest::{OBJECT_HASH_BYTES, Siblings};

/// A hash of the tree.
pub(super) type TreeHash = [u8; OBJECT_HASH_BYTES];

/// The state after the bytes of the block that starts at byte `offset`.
pub(super) fn absorb(offset: u64, block: &[u8]) -> blake3::Hasher {
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(block.len());
    let mut hasher = blake3::Hasher::new();
    hasher.set_input_offset(offset);
    hasher.update(block);
    hasher
}

/// The hash of an absorbed block that has neighbours.
pub(super) fn as_part(absorbed: &blake3::Hasher) -> TreeHash {
    absorbed.finalize_non_root()
}

/// The hash of an absorbed block that is the whole object: the tree root.
pub(super) fn as_whole(absorbed: &blake3::Hasher) -> TreeHash {
    absorbed.finalize().into()
}

/// The hash of the block that starts at byte `offset` of its object.
pub(super) fn block_hash(offset: u64, is_only_block: bool, block: &[u8]) -> TreeHash {
    let absorbed = absorb(offset, block);
    if is_only_block {
        as_whole(&absorbed)
    } else {
        as_part(&absorbed)
    }
}

/// The hash above two neighbours. The root of the tree is hashed apart from
/// every other join, so a part of an object never passes as a whole one.
pub(super) fn join(left: &TreeHash, right: &TreeHash, joins_root: bool) -> TreeHash {
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(left.len() + right.len());
    if joins_root {
        merge_subtrees_root(left, right, Mode::Hash).into()
    } else {
        merge_subtrees_non_root(left, right, Mode::Hash)
    }
}

/// The root that a block with `leaf_hash` and `proof` give along `walk`. The
/// caller checked that the proof has one hash for each step.
pub(super) fn climb(leaf_hash: TreeHash, walk: Siblings, proof: &[u8]) -> TreeHash {
    let (neighbours, _) = proof.as_chunks::<OBJECT_HASH_BYTES>();
    walk.zip(neighbours)
        .fold(leaf_hash, |below, (sibling, neighbour)| {
            if sibling.is_left() {
                join(neighbour, &below, sibling.joins_root)
            } else {
                join(&below, neighbour, sibling.joins_root)
            }
        })
}
