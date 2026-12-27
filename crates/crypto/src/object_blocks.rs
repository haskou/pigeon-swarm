// SPDX-License-Identifier: AGPL-3.0-only
//! Large objects of the data plane: the root that names an object, and the check
//! of each block at its arrival (ADR 0009 section 2.1).
//!
//! An object is ciphertext, and its tree root is its plain BLAKE3-256 hash. This
//! is a custom construction (threat model section 3): `tree_hash` hashes a block
//! and joins two hashes with `blake3::hazmat`, and [`ObjectManifest::siblings`]
//! says which hash comes next. No secret is touched, and the comparisons of
//! roots are ordinary ones: whoever sends the bytes was asked for this object
//! root, so the time of a refusal tells it nothing new.
//!
//! | range | input | result | then |
//! |---|---|---|---|
//! | live | wrong length of the proof or of the block | refused before any hash | refused |
//! | live | a block that does not reach the tree root | [`BlockError::HashMismatch`] | refused |
//! | live | the next block | [`VerifiedBlock`] | live, or finished after the last |
//! | finished | any block | [`BlockError::RangeFinished`] | finished |
//! | refused | any block | [`BlockError::RangeRefused`] | refused |

use pigeon_proto::object_manifest::{
    MAX_OBJECT_MANIFEST_READ_BYTES, ManifestError, OBJECT_HASH_BYTES, ObjectManifest, ObjectRoot,
};

pub mod build;
mod tree_hash;

/// Hash prefix of the object root: 25 ASCII bytes, no NUL, no length prefix (ADR
/// 0009 section 2.1, ADR 0001 section 2.3.1).
const OBJECT_MANIFEST_PREFIX: &[u8] = b"pigeon.object-manifest.v1";

const _: () = assert!(OBJECT_MANIFEST_PREFIX.len() == 25);

/// The object root of the encoded manifest `manifest`:
/// `BLAKE3-256("pigeon.object-manifest.v1" || manifest)`.
fn object_root(manifest: &[u8]) -> ObjectRoot {
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(OBJECT_MANIFEST_PREFIX.len() + manifest.len());
    let mut hasher = blake3::Hasher::new();
    hasher.update(OBJECT_MANIFEST_PREFIX);
    hasher.update(manifest);
    ObjectRoot::new(hasher.finalize().into())
}

/// A manifest that matches its object root. Built only by a check of the root,
/// or from the blocks themselves ([`build::ObjectBuilder`]).
#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    object_root: ObjectRoot,
    manifest: ObjectManifest,
}

impl VerifiedManifest {
    /// Opens the bytes that a storing node sent as the manifest of `object_root`.
    ///
    /// The order is size, root, version, length, fields: bytes that the sender of
    /// the object never made are [`ManifestError::RootMismatch`], so another
    /// replica is worth a try, and every later refusal is final for the object.
    ///
    /// # Errors
    ///
    /// [`ManifestError`], the first failing check.
    pub fn open(object_root: &ObjectRoot, bytes: &[u8]) -> Result<Self, ManifestError> {
        if !(1..=MAX_OBJECT_MANIFEST_READ_BYTES).contains(&bytes.len()) {
            return Err(ManifestError::ReadSize(bytes.len()));
        }
        if self::object_root(bytes) != *object_root {
            return Err(ManifestError::RootMismatch);
        }
        Ok(Self {
            object_root: *object_root,
            manifest: ObjectManifest::decode(bytes)?,
        })
    }

    /// [`Self::open`] for a reader that was also told the length of the
    /// ciphertext, `object_len`.
    ///
    /// # Errors
    ///
    /// As [`Self::open`], then [`ManifestError::DescribedLength`] when the
    /// manifest has another length.
    pub fn open_described(
        object_root: &ObjectRoot,
        object_len: u64,
        bytes: &[u8],
    ) -> Result<Self, ManifestError> {
        let opened = Self::open(object_root, bytes)?;
        if opened.manifest.object_len() != object_len {
            return Err(ManifestError::DescribedLength);
        }
        Ok(opened)
    }

    /// The manifest of an object whose tree root this crate computed.
    fn of_built(manifest: ObjectManifest) -> Self {
        Self {
            object_root: object_root(&manifest.encode()),
            manifest,
        }
    }

    /// The root that names the object.
    #[must_use]
    pub const fn object_root(&self) -> &ObjectRoot {
        &self.object_root
    }

    /// The manifest.
    #[must_use]
    pub const fn manifest(&self) -> &ObjectManifest {
        &self.manifest
    }

    /// The check of one response that carries `count` blocks from block `first`.
    /// Ranges are independent: each response of each node has its own.
    ///
    /// # Errors
    ///
    /// [`RangeError`] when the range is empty or leaves the object.
    pub fn range(&self, first: u64, count: u64) -> Result<RangeVerifier, RangeError> {
        if count == 0 {
            return Err(RangeError::EmptyRange);
        }
        match first.checked_add(count) {
            Some(end) if end <= self.manifest.block_count() => Ok(RangeVerifier {
                manifest: self.manifest,
                next: first,
                end,
                refused: false,
            }),
            _ => Err(RangeError::OutOfRange),
        }
    }
}

/// Why a range of blocks cannot be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    /// The range has no block.
    #[error("a range has at least one block")]
    EmptyRange,
    /// The range ends after the last block of the object.
    #[error("the range ends after the last block")]
    OutOfRange,
}

/// Why a block was refused at its arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    /// The proof has not the one length that the block needs. Nothing was hashed.
    #[error("the proof of the block has the wrong length")]
    ProofLength,
    /// The block has not the one length that its place gives. Nothing was hashed.
    #[error("the block has the wrong length")]
    BlockLength,
    /// The block and its proof do not reach the tree root: changed bytes, another
    /// place, another object or another proof.
    #[error("the block does not match the tree root")]
    HashMismatch,
    /// Every block of the range was accepted already.
    #[error("the range is complete")]
    RangeFinished,
    /// An earlier block of the range was refused.
    #[error("the range was refused")]
    RangeRefused,
}

/// Checks the blocks of one range in their order, each at its arrival. It keeps
/// no block and no hash; after a refusal it accepts nothing more.
#[derive(Debug)]
pub struct RangeVerifier {
    manifest: ObjectManifest,
    next: u64,
    end: u64,
    refused: bool,
}

impl RangeVerifier {
    /// Checks the next block of the range with the proof that came in front of it.
    ///
    /// The two lengths are checked first, so a refusal costs at most one hash of
    /// one block and [`MAX_PROOF_HASHES`] joins.
    ///
    /// # Errors
    ///
    /// [`BlockError`]. A refused block ends the range.
    ///
    /// [`MAX_PROOF_HASHES`]: pigeon_proto::object_manifest::MAX_PROOF_HASHES
    pub fn accept<'block>(
        &mut self,
        proof: &[u8],
        ciphertext_block: &'block [u8],
    ) -> Result<VerifiedBlock<'block>, BlockError> {
        if self.refused {
            return Err(BlockError::RangeRefused);
        }
        if self.next == self.end {
            return Err(BlockError::RangeFinished);
        }
        let checked = self.check(self.next, proof, ciphertext_block);
        match checked {
            Ok(_) => self.next += 1,
            Err(_) => self.refused = true,
        }
        checked
    }

    /// Checks one block of the object: the lengths, then the hash.
    fn check<'block>(
        &self,
        index: u64,
        proof: &[u8],
        block: &'block [u8],
    ) -> Result<VerifiedBlock<'block>, BlockError> {
        if proof.len() != self.manifest.proof_len(index) {
            return Err(BlockError::ProofLength);
        }
        if block.len() as u64 != self.manifest.block_len(index) {
            return Err(BlockError::BlockLength);
        }
        let block_count = self.manifest.block_count();
        let offset = index * self.manifest.block_size().bytes();
        let leaf_hash = tree_hash::block_hash(offset, block_count == 1, block);
        let reached = tree_hash::climb(leaf_hash, self.manifest.siblings(index), proof);
        if reached != *self.manifest.tree_root().as_bytes() {
            return Err(BlockError::HashMismatch);
        }
        Ok(VerifiedBlock {
            index,
            is_last: index + 1 == block_count,
            bytes: block,
            leaf_hash,
        })
    }
}

/// A block that belongs at its place in its object. Built only by
/// [`RangeVerifier::accept`].
pub struct VerifiedBlock<'block> {
    index: u64,
    is_last: bool,
    bytes: &'block [u8],
    leaf_hash: [u8; OBJECT_HASH_BYTES],
}

impl<'block> VerifiedBlock<'block> {
    /// The number of the block in its object, from 0.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Whether this is the last block of the object.
    #[must_use]
    pub const fn is_last(&self) -> bool {
        self.is_last
    }

    /// The checked ciphertext.
    #[must_use]
    pub const fn bytes(&self) -> &'block [u8] {
        self.bytes
    }

    /// The hash of the block in the tree. A holder of all of them makes the
    /// proofs of the object ([`build::BlockTree::from_leaves`]).
    #[must_use]
    pub const fn leaf_hash(&self) -> &[u8; OBJECT_HASH_BYTES] {
        &self.leaf_hash
    }
}

#[cfg(test)]
mod tests;
