// SPDX-License-Identifier: AGPL-3.0-only
//! The maker's side of a large object: its manifest from its blocks, and the
//! proof of each block (ADR 0009 section 2.1).

use std::num::NonZeroU64;

use pigeon_proto::object_manifest::{
    BlockSize, OBJECT_HASH_BYTES, ObjectManifest, Siblings, TreeRoot,
};

use super::VerifiedManifest;
use super::tree_hash::{self, TreeHash};

/// Why the blocks do not make an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// A block with no byte.
    #[error("a block has at least one byte")]
    EmptyBlock,
    /// A block longer than the block size.
    #[error("a block is longer than the block size")]
    BlockTooLong,
    /// A block after one that was shorter than the block size.
    #[error("only the last block may be shorter than the block size")]
    AfterShortBlock,
    /// The length of the object does not fit its field.
    #[error("the object is too long")]
    ObjectTooLong,
    /// The object has no block.
    #[error("an object has at least one block")]
    NoBlocks,
}

/// Takes the blocks of an object in their order and gives its manifest and its
/// tree. It keeps 32 bytes for each block and never the block.
pub struct ObjectBuilder {
    block_size: BlockSize,
    object_len: u64,
    leaves: Vec<TreeHash>,
    /// The hash of the first block as a whole object, for an object of one block.
    first_as_whole: TreeHash,
}

impl ObjectBuilder {
    /// A builder with no block yet.
    #[must_use]
    pub const fn new(block_size: BlockSize) -> Self {
        Self {
            block_size,
            object_len: 0,
            leaves: Vec::new(),
            first_as_whole: [0; OBJECT_HASH_BYTES],
        }
    }

    /// Adds the next block of ciphertext. Every block has exactly the block size,
    /// except the last, which may be shorter. A refused block changes nothing.
    ///
    /// # Errors
    ///
    /// [`BuildError`], before the block is hashed.
    pub fn push(&mut self, ciphertext_block: &[u8]) -> Result<(), BuildError> {
        let block_len = ciphertext_block.len() as u64;
        if block_len == 0 {
            return Err(BuildError::EmptyBlock);
        }
        if block_len > self.block_size.bytes() {
            return Err(BuildError::BlockTooLong);
        }
        if !self.object_len.is_multiple_of(self.block_size.bytes()) {
            return Err(BuildError::AfterShortBlock);
        }
        let object_len = self
            .object_len
            .checked_add(block_len)
            .ok_or(BuildError::ObjectTooLong)?;
        let absorbed = tree_hash::absorb(self.object_len, ciphertext_block);
        if self.leaves.is_empty() {
            self.first_as_whole = tree_hash::as_whole(&absorbed);
        }
        self.leaves.push(tree_hash::as_part(&absorbed));
        self.object_len = object_len;
        Ok(())
    }

    /// The manifest and the tree of the blocks so far.
    ///
    /// # Errors
    ///
    /// [`BuildError::NoBlocks`] when no block was added.
    pub fn finish(mut self) -> Result<(VerifiedManifest, BlockTree), BuildError> {
        if let [only] = self.leaves.as_mut_slice() {
            *only = self.first_as_whole;
        }
        let tree = BlockTree::grow(self.leaves);
        let (Some(object_len), Some(root)) = (NonZeroU64::new(self.object_len), tree.root()) else {
            return Err(BuildError::NoBlocks);
        };
        let manifest = ObjectManifest::new(self.block_size, object_len, TreeRoot::new(root));
        Ok((VerifiedManifest::of_built(manifest), tree))
    }
}

/// Why kept leaf hashes are not those of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeavesError {
    /// Not one hash for each block. Nothing was hashed.
    #[error("the number of leaf hashes is not the number of blocks")]
    Count,
    /// The hashes do not reach the tree root of the manifest.
    #[error("the leaf hashes do not match the tree root")]
    RootMismatch,
}

/// Every hash of the block tree of one object, for the proofs of its blocks:
/// about 64 bytes for each block. It always matches the manifest it was made
/// with.
pub struct BlockTree {
    /// The hashes of the blocks first, the root alone last.
    levels: Vec<Vec<TreeHash>>,
}

impl BlockTree {
    /// The tree over the leaf hashes that a holder of the object `manifest` kept
    /// ([`super::VerifiedBlock::leaf_hash`]), in the order of the blocks.
    ///
    /// # Errors
    ///
    /// [`LeavesError::Count`] before anything is allocated or hashed, then
    /// [`LeavesError::RootMismatch`].
    pub fn from_leaves(
        manifest: &VerifiedManifest,
        leaf_hashes: Vec<[u8; OBJECT_HASH_BYTES]>,
    ) -> Result<Self, LeavesError> {
        let manifest = manifest.manifest();
        if leaf_hashes.len() as u64 != manifest.block_count() {
            return Err(LeavesError::Count);
        }
        let tree = Self::grow(leaf_hashes);
        if tree.root() != Some(*manifest.tree_root().as_bytes()) {
            return Err(LeavesError::RootMismatch);
        }
        Ok(tree)
    }

    /// Joins `leaves` level by level. The way of block 0 has a neighbour on every
    /// level, so its walk counts the levels.
    pub(super) fn grow(leaves: Vec<TreeHash>) -> Self {
        let mut levels = Vec::new();
        let mut level = leaves;
        for step in Siblings::new(0, last_index(&level)) {
            let (pairs, alone) = level.as_chunks::<2>();
            let above = pairs
                .iter()
                .map(|[left, right]| tree_hash::join(left, right, step.joins_root))
                .chain(alone.iter().copied())
                .collect();
            levels.push(std::mem::replace(&mut level, above));
        }
        levels.push(level);
        Self { levels }
    }

    /// The root of the tree; none for a tree with no block.
    pub(super) fn root(&self) -> Option<TreeHash> {
        self.levels.last()?.first().copied()
    }

    /// The hash `index` of level `level`.
    fn hash_at(&self, level: u32, index: u64) -> Option<TreeHash> {
        let level = self.levels.get(usize::try_from(level).ok()?)?;
        level.get(usize::try_from(index).ok()?).copied()
    }

    /// The proof of block `index`, as [`super::RangeVerifier::accept`] takes it:
    /// empty for the only block of an object, none when there is no such block.
    #[must_use]
    pub fn proof(&self, index: u64) -> Option<Vec<u8>> {
        self.hash_at(0, index)?;
        let hashes: Option<Vec<TreeHash>> = Siblings::new(index, last_index(self.levels.first()?))
            .map(|sibling| self.hash_at(sibling.level, sibling.index))
            .collect();
        Some(hashes?.concat())
    }
}

/// The index of the last block of `leaves`, 0 when there is none.
fn last_index(leaves: &[TreeHash]) -> u64 {
    (leaves.len() as u64).saturating_sub(1)
}

#[cfg(test)]
mod tests;
