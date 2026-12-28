// SPDX-License-Identifier: AGPL-3.0-only
//! The requests and answers of the block protocol, `/pigeon/blocks/1`, and their
//! limits (ADR 0009 section 2.9). No stream and no clock: `pigeon-net` (`blocks`)
//! has both.
//!
//! | request | bytes | layout |
//! |---|---|---|
//! | manifest | 33 | `0x01`, object root (32) |
//! | range | 42 | `0x02`, object root (32), first block (8, big-endian), number of blocks (1) |
//!
//! The first byte of a request fixes its length. An answer starts with an
//! [`AnswerCode`]; in a range each block has its own. No answer states an index
//! or the length of a block: the reader takes them from its checked
//! [`ObjectManifest`]. The caps are part of the protocol, the same at every node.

use crate::object_manifest::{
    BlockSize, MAX_PROOF_BYTES, OBJECT_HASH_BYTES, ObjectManifest, ObjectRoot,
};

/// The protocol id. Any other layout, code or cap takes a new one (ADR 0012
/// section 10.2 row V26).
pub const PROTOCOL_NAME: &str = "/pigeon/blocks/1";

/// Length of the request for a manifest.
pub const MANIFEST_REQUEST_BYTES: usize = 1 + OBJECT_HASH_BYTES;

/// Length of the request for a range, the longest request.
pub const RANGE_REQUEST_BYTES: usize = MANIFEST_REQUEST_BYTES + size_of::<u64>() + 1;

/// The most blocks of one range.
pub const MAX_RANGE_BLOCKS: u8 = 64;

/// The most bytes of blocks in one range, counted in whole block sizes.
pub const MAX_RANGE_BYTES: u64 = 4 << 20;

/// The most bytes of one block in an answer: its code, its proof and the block.
pub const MAX_BLOCK_ANSWER_BYTES: usize = 1 + MAX_PROOF_BYTES + (1 << BlockSize::MAX.log2());

/// The most bytes of the answer to a range: [`MAX_RANGE_BLOCKS`] of the smallest
/// blocks, which are [`MAX_RANGE_BYTES`] together, with their codes and proofs.
pub const MAX_RANGE_ANSWER_BYTES: usize =
    MAX_RANGE_BLOCKS as usize * (1 + MAX_PROOF_BYTES + (1 << BlockSize::MIN.log2()));

/// Why a range of blocks is no range of the protocol, or none of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    /// The range has no block.
    #[error("a range has at least one block")]
    Empty,
    /// More blocks than any range may have.
    #[error("a range has at most 64 blocks, got {0}")]
    TooManyBlocks(u8),
    /// The end of the range is no block number.
    #[error("the end of the range is above the largest block number")]
    Overflow,
    /// More bytes than any range may have, at the block size of the object.
    #[error("a range has at most 4 MiB")]
    TooManyBytes,
    /// The range ends after the last block of the object.
    #[error("the range ends after the last block")]
    PastObject,
}

/// Why the bytes of a request were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The first byte names no request, or there is none.
    #[error("the kind of the request is not known")]
    UnknownKind,
    /// Not the one length of the kind.
    #[error("the request has the wrong length: {0}")]
    Length(usize),
    /// The range can be a range of no object.
    #[error("the range of the request is refused")]
    Range(#[source] RangeError),
}

/// 1 to 64 blocks in their order, with an end that is a block number. Whether an
/// object has them is [`BlockRange::check_against`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRange {
    first: u64,
    count: u8,
}

impl BlockRange {
    /// The range of `count` blocks from block `first`.
    ///
    /// # Errors
    ///
    /// [`RangeError::Empty`], [`RangeError::TooManyBlocks`] or
    /// [`RangeError::Overflow`].
    pub const fn new(first: u64, count: u8) -> Result<Self, RangeError> {
        if count == 0 {
            return Err(RangeError::Empty);
        }
        if count > MAX_RANGE_BLOCKS {
            return Err(RangeError::TooManyBlocks(count));
        }
        if first.checked_add(count as u64).is_none() {
            return Err(RangeError::Overflow);
        }
        Ok(Self { first, count })
    }

    /// The first block.
    #[must_use]
    pub const fn first(self) -> u64 {
        self.first
    }

    /// The number of blocks, 1 to 64.
    #[must_use]
    pub const fn count(self) -> u8 {
        self.count
    }

    /// The block after the last one of the range.
    #[must_use]
    pub const fn end(self) -> u64 {
        self.first + self.count as u64
    }

    /// Whether the object of `manifest` has these blocks, and they are not above
    /// [`MAX_RANGE_BYTES`]. The one rule of both ends of the protocol.
    ///
    /// # Errors
    ///
    /// [`RangeError::TooManyBytes`] or [`RangeError::PastObject`].
    pub const fn check_against(self, manifest: &ObjectManifest) -> Result<(), RangeError> {
        if self.count as u64 * manifest.block_size().bytes() > MAX_RANGE_BYTES {
            return Err(RangeError::TooManyBytes);
        }
        if self.end() > manifest.block_count() {
            return Err(RangeError::PastObject);
        }
        Ok(())
    }
}

/// The kinds of requests, by the first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// `0x01`: the manifest of an object.
    Manifest,
    /// `0x02`: a range of blocks of an object.
    Range,
}

impl RequestKind {
    /// The kind that `byte` names. Any other byte is no request.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x01 => Self::Manifest,
            0x02 => Self::Range,
            _ => return None,
        })
    }

    /// The first byte of a request of this kind.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Manifest => 0x01,
            Self::Range => 0x02,
        }
    }

    /// The exact length of a request of this kind, with its first byte.
    #[must_use]
    pub const fn request_len(self) -> usize {
        match self {
            Self::Manifest => MANIFEST_REQUEST_BYTES,
            Self::Range => RANGE_REQUEST_BYTES,
        }
    }
}

/// One request of the block protocol. `Debug` shows the first four bytes of the
/// object root and no more: whoever knows the root can fetch the ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRequest {
    /// The manifest of an object.
    Manifest(ObjectRoot),
    /// A range of blocks of an object.
    Range(ObjectRoot, BlockRange),
}

impl BlockRequest {
    /// The object that the request names.
    #[must_use]
    pub const fn object(&self) -> &ObjectRoot {
        match self {
            Self::Manifest(object) | Self::Range(object, _) => object,
        }
    }

    /// The encoded request, the one encoding of its value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Manifest(object) => {
                [&[RequestKind::Manifest.as_byte()][..], object.as_bytes()].concat()
            }
            Self::Range(object, range) => [
                &[RequestKind::Range.as_byte()][..],
                object.as_bytes(),
                &range.first.to_be_bytes(),
                &[range.count],
            ]
            .concat(),
        }
    }

    /// Reads one whole request: the kind, the exact length, then the range.
    ///
    /// # Errors
    ///
    /// [`RequestError`], the first failing check.
    pub fn decode(bytes: &[u8]) -> Result<Self, RequestError> {
        let (kind, body) = bytes.split_first().ok_or(RequestError::UnknownKind)?;
        let kind = RequestKind::from_byte(*kind).ok_or(RequestError::UnknownKind)?;
        let wrong_length = RequestError::Length(bytes.len());
        let (object, rest) = body.split_first_chunk().ok_or(wrong_length)?;
        let object = ObjectRoot::new(*object);
        match (kind, rest) {
            (RequestKind::Manifest, []) => Ok(Self::Manifest(object)),
            (RequestKind::Range, [first @ .., count]) => {
                let first = first.try_into().map_err(|_| wrong_length)?;
                let range = BlockRange::new(u64::from_be_bytes(first), *count);
                Ok(Self::Range(object, range.map_err(RequestError::Range)?))
            }
            _ => Err(wrong_length),
        }
    }
}

/// The first byte of an answer, and of each block of a range. A code other than
/// [`AnswerCode::Follows`] ends the answer, also in the middle of a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerCode {
    /// `0x00`: a manifest or a block follows.
    Follows,
    /// `0x01`: a limit of the node; another node may serve now.
    Busy,
    /// `0x02`: the kind of the request is not known. The stream ends.
    NotUnderstood,
    /// `0x03`: the node does not serve the object. It does not say why.
    Unavailable,
    /// `0x04`: the range is empty, too long or outside the object.
    BadRange,
}

impl AnswerCode {
    /// The code that `byte` is. Any other byte refuses the answer.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x00 => Self::Follows,
            0x01 => Self::Busy,
            0x02 => Self::NotUnderstood,
            0x03 => Self::Unavailable,
            0x04 => Self::BadRange,
            _ => return None,
        })
    }

    /// The byte of the code.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Follows => 0x00,
            Self::Busy => 0x01,
            Self::NotUnderstood => 0x02,
            Self::Unavailable => 0x03,
            Self::BadRange => 0x04,
        }
    }
}

/// The end of a download that no node could finish (ADR 0033 section 2.6). It
/// says unavailable and never lost: another node may still hold the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the object is unavailable, nodes asked: {holders_asked}")]
pub struct ObjectUnavailable {
    /// The object that was asked for.
    pub object: ObjectRoot,
    /// The nodes that had a try.
    pub holders_asked: usize,
}

#[cfg(test)]
mod tests;
