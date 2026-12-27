// SPDX-License-Identifier: AGPL-3.0-only
//! The manifest of a large object of the data plane, its limits and the block
//! arithmetic (ADR 0009 section 2.1). No hash is computed here: `pigeon-crypto`
//! (`object_blocks`) computes every root and checks every block.
//!
//! An object is the ciphertext as it is stored. Its manifest is 42 bytes, with
//! one encoding for each value:
//!
//! | offset | bytes | field | rule |
//! |---|---|---|---|
//! | 0 | 1 | version | `0x01` |
//! | 1 | 1 | base-2 logarithm of the block size | 16 to 20 |
//! | 2 | 8 | object length, big-endian | not 0 |
//! | 10 | 32 | tree root | BLAKE3-256 of the object |

use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU64;
use std::ops::Range;

/// Length of an encoded manifest (ADR 0009 section 2.1).
pub const OBJECT_MANIFEST_BYTES: usize = 42;

/// The longest input that is read as a manifest. It leaves room above
/// [`OBJECT_MANIFEST_BYTES`], so a longer manifest of a later version is refused
/// by its version (ADR 0009 section 2.1).
pub const MAX_OBJECT_MANIFEST_READ_BYTES: usize = 64;

/// The only version of the manifest: the floor and the newest (ADR 0012 section
/// 10.2 row V25).
pub const OBJECT_MANIFEST_VERSION: u8 = 1;

/// Length of a hash of the block tree, of a tree root and of an object root.
pub const OBJECT_HASH_BYTES: usize = 32;

/// The most hashes that prove one block: an object of `u64::MAX` bytes in blocks
/// of 64 KiB (ADR 0009 section 2.1).
pub const MAX_PROOF_HASHES: usize = 48;

/// The most bytes that prove one block.
pub const MAX_PROOF_BYTES: usize = MAX_PROOF_HASHES * OBJECT_HASH_BYTES;

/// Offset of the object length in an encoded manifest.
const OBJECT_LEN_AT: usize = 2;
/// Offset of the tree root in an encoded manifest.
const TREE_ROOT_AT: usize = 10;

const _: () = assert!(TREE_ROOT_AT + OBJECT_HASH_BYTES == OBJECT_MANIFEST_BYTES);

/// Why a manifest was refused. It carries no byte of a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// The input is empty or longer than [`MAX_OBJECT_MANIFEST_READ_BYTES`].
    #[error("an object manifest is read from 1 to {MAX_OBJECT_MANIFEST_READ_BYTES} bytes, got {0}")]
    ReadSize(usize),
    /// The bytes are not the manifest that the object root names: another
    /// replica may still have the right one.
    #[error("the manifest does not match the object root")]
    RootMismatch,
    /// A version that this release does not read.
    #[error("object manifest version {0} is not supported")]
    UnsupportedVersion(u8),
    /// Not the exact length of the version.
    #[error("an object manifest is {OBJECT_MANIFEST_BYTES} bytes, got {0}")]
    Length(usize),
    /// A block size outside the accepted range.
    #[error("the block size 2^{0} is outside 2^16 to 2^20")]
    BlockSize(u8),
    /// The object length is zero.
    #[error("an object has at least one byte")]
    EmptyObject,
    /// The object length differs from the length the reader was told.
    #[error("the manifest names another object length than the descriptor")]
    DescribedLength,
}

/// A block size: a power of two from 64 KiB to 1 MiB, so every block but the
/// last is a complete part of the hash tree (ADR 0009 section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSize(u8);

impl BlockSize {
    /// 64 KiB.
    pub const MIN: Self = Self(16);
    /// 1 MiB, the most unchecked bytes that a reader holds for one block.
    pub const MAX: Self = Self(20);
    /// 256 KiB.
    pub const DEFAULT: Self = Self(18);

    /// The block size of `2^log2` bytes.
    ///
    /// # Errors
    ///
    /// [`ManifestError::BlockSize`] outside [`Self::MIN`] to [`Self::MAX`].
    pub const fn from_log2(log2: u8) -> Result<Self, ManifestError> {
        if log2 >= Self::MIN.0 && log2 <= Self::MAX.0 {
            Ok(Self(log2))
        } else {
            Err(ManifestError::BlockSize(log2))
        }
    }

    /// The base-2 logarithm of the size.
    #[must_use]
    pub const fn log2(self) -> u8 {
        self.0
    }

    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        1 << self.0
    }
}

/// Writes the name of a root and its first four bytes only.
fn write_short(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    bytes: &[u8; OBJECT_HASH_BYTES],
) -> fmt::Result {
    let [first, second, third, fourth, ..] = bytes;
    write!(
        f,
        "{name}({first:02x}{second:02x}{third:02x}{fourth:02x}..)"
    )
}

/// The one value that names an object: a hash over its manifest, which
/// `pigeon-crypto` computes (ADR 0009 section 2.1).
///
/// Whoever knows it can fetch the ciphertext, and it links a message to a stored
/// object, so it is never logged whole: no `Display`, and `Debug` shows only the
/// first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectRoot([u8; OBJECT_HASH_BYTES]);

impl ObjectRoot {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; OBJECT_HASH_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; OBJECT_HASH_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ObjectRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_short(f, "ObjectRoot", &self.0)
    }
}

/// The plain BLAKE3-256 hash of an object, the root of its block tree. A type of
/// its own, so it never stands where an [`ObjectRoot`] is expected. `Debug` shows
/// only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeRoot([u8; OBJECT_HASH_BYTES]);

impl TreeRoot {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; OBJECT_HASH_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; OBJECT_HASH_BYTES] {
        &self.0
    }
}

impl fmt::Debug for TreeRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_short(f, "TreeRoot", &self.0)
    }
}

/// The manifest of one object. Every value it can hold has one encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectManifest {
    block_size: BlockSize,
    object_len: NonZeroU64,
    tree_root: TreeRoot,
}

impl ObjectManifest {
    /// The manifest of an object of `object_len` bytes.
    #[must_use]
    pub const fn new(block_size: BlockSize, object_len: NonZeroU64, tree_root: TreeRoot) -> Self {
        Self {
            block_size,
            object_len,
            tree_root,
        }
    }

    /// The encoded manifest.
    #[must_use]
    pub fn encode(&self) -> [u8; OBJECT_MANIFEST_BYTES] {
        let mut bytes = [0; OBJECT_MANIFEST_BYTES];
        bytes[0] = OBJECT_MANIFEST_VERSION;
        bytes[1] = self.block_size.log2();
        bytes[OBJECT_LEN_AT..TREE_ROOT_AT].copy_from_slice(&self.object_len().to_be_bytes());
        bytes[TREE_ROOT_AT..].copy_from_slice(self.tree_root.as_bytes());
        bytes
    }

    /// Reads a manifest: the version, then the exact length, then each field.
    ///
    /// It hashes nothing. A manifest from the network is read by
    /// `pigeon_crypto::object_blocks::VerifiedManifest`, which compares the
    /// object root first.
    ///
    /// # Errors
    ///
    /// [`ManifestError`], the first failing check.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let version = *bytes.first().ok_or(ManifestError::ReadSize(0))?;
        if version != OBJECT_MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(version));
        }
        let bytes: &[u8; OBJECT_MANIFEST_BYTES] = bytes
            .try_into()
            .map_err(|_| ManifestError::Length(bytes.len()))?;
        let block_size = BlockSize::from_log2(bytes[1])?;
        let mut object_len = [0; TREE_ROOT_AT - OBJECT_LEN_AT];
        object_len.copy_from_slice(&bytes[OBJECT_LEN_AT..TREE_ROOT_AT]);
        let object_len = NonZeroU64::new(u64::from_be_bytes(object_len));
        let mut tree_root = [0; OBJECT_HASH_BYTES];
        tree_root.copy_from_slice(&bytes[TREE_ROOT_AT..]);
        Ok(Self::new(
            block_size,
            object_len.ok_or(ManifestError::EmptyObject)?,
            TreeRoot::new(tree_root),
        ))
    }

    /// The size of every block but the last.
    #[must_use]
    pub const fn block_size(&self) -> BlockSize {
        self.block_size
    }

    /// The length of the object in bytes, never 0.
    #[must_use]
    pub const fn object_len(&self) -> u64 {
        self.object_len.get()
    }

    /// The root of the block tree.
    #[must_use]
    pub const fn tree_root(&self) -> &TreeRoot {
        &self.tree_root
    }

    /// The index of the last block, for any length without overflow.
    const fn last_block(&self) -> u64 {
        (self.object_len() - 1) >> self.block_size.log2()
    }

    /// The number of blocks, at least 1.
    #[must_use]
    pub const fn block_count(&self) -> u64 {
        self.last_block() + 1
    }

    /// The exact length of block `index`: the block size, or the rest of the
    /// object for the last block. 0 when the object has no such block.
    #[must_use]
    pub fn block_len(&self, index: u64) -> u64 {
        let last_block = self.last_block();
        match index.cmp(&last_block) {
            Ordering::Less => self.block_size.bytes(),
            Ordering::Equal => self.object_len() - last_block * self.block_size.bytes(),
            Ordering::Greater => 0,
        }
    }

    /// The neighbours that prove block `index`, lowest first. Empty for the only
    /// block of an object, and when the object has no such block.
    #[must_use]
    pub const fn siblings(&self, index: u64) -> Siblings {
        Siblings::new(index, self.last_block())
    }

    /// The exact length in bytes of the proof of block `index`, at most
    /// [`MAX_PROOF_BYTES`].
    #[must_use]
    pub fn proof_len(&self, index: u64) -> usize {
        self.siblings(index).count() * OBJECT_HASH_BYTES
    }
}

/// One neighbour on the way from a block to the root of the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sibling {
    /// The level of the neighbour: 0 for the blocks, one more for each join.
    pub level: u32,
    /// The index of the neighbour in its level.
    pub index: u64,
    /// Whether the join with this neighbour gives the root of the tree.
    pub joins_root: bool,
}

impl Sibling {
    /// Whether the neighbour stands on the left of the way to the root.
    #[must_use]
    pub const fn is_left(&self) -> bool {
        self.index.is_multiple_of(2)
    }
}

/// The one walk from a block to the root of the tree, for the reader and for
/// the maker of proofs (ADR 0009 section 2.1).
///
/// On each level the neighbour of node `n` is `n ^ 1`. The last node of a level
/// with an odd number of nodes has none: it moves up as it is.
#[derive(Debug, Clone)]
pub struct Siblings {
    index: u64,
    last_block: u64,
    levels: Range<u32>,
}

impl Siblings {
    /// The walk from block `index` of an object whose last block is
    /// `last_block`. Empty when `index` is after it.
    #[must_use]
    pub const fn new(index: u64, last_block: u64) -> Self {
        let top = if index <= last_block {
            last_block.bit_width()
        } else {
            0
        };
        Self {
            index,
            last_block,
            levels: 0..top,
        }
    }
}

impl Iterator for Siblings {
    type Item = Sibling;

    fn next(&mut self) -> Option<Sibling> {
        let (index, last_block) = (self.index, self.last_block);
        self.levels.find_map(|level| {
            let last_node = last_block >> level;
            let neighbour = (index >> level) ^ 1;
            (neighbour <= last_node).then_some(Sibling {
                level,
                index: neighbour,
                joins_root: last_node == 1,
            })
        })
    }
}

#[cfg(test)]
mod tests;
