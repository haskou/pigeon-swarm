// SPDX-License-Identifier: AGPL-3.0-only
//! The highest bundle version and batch sequence this device signed, and the
//! layout of its stored record (ADR 0014 sections 2.6 rule (b) and 2.9; section
//! 8, "Re-sign window and publication exits: values").
//!
//! A node answers `STALE` for a write at or below its floor, even after a
//! purge; the node's number is only a hint bounded by
//! [`RESIGN_WINDOW`](super::RESIGN_WINDOW), so a signature starts from what the
//! device really signed.
//!
//! `publication.signed.v1` is `u8 format (1) || u64 BE bundle version || u64 BE
//! batch sequence`, exactly 17 bytes, both numbers at least 1: the exact length
//! and the format byte are its canonical gate. [`SignedFloor::raised_to`] takes
//! the larger of each field. The store and the bootstrap are the caller's.

use crate::{
    record::{LayoutError, RecordReader, RecordWriter},
    registration::FIRST_VERSION,
};

/// The layout version byte.
const FORMAT: u8 = 1;

/// The exact length of the record: the format byte and two `u64`.
const RECORD_BYTES: usize = 17;

/// What a profile that holds no signed counter has signed: its first bundle and
/// batch, at [`FIRST_VERSION`] (the creation of the identity writes no
/// counter).
pub const FIRST_SIGNED: SignedFloor = SignedFloor {
    bundle_version: FIRST_VERSION,
    batch_sequence: FIRST_VERSION,
};

/// Why stored bytes are not a signed counter. No variant carries record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignedFloorError {
    /// The bytes break the fixed layout (format byte or length).
    #[error("the signed counter record breaks its layout")]
    Layout(#[from] LayoutError),
    /// A number is 0, which no signature of a device has.
    #[error("the signed counter record holds a zero number")]
    ZeroNumber,
}

/// What a device has signed so far for its bundle and its batches. Public
/// numbers, no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedFloor {
    /// The highest bundle version signed.
    pub bundle_version: u64,
    /// The highest batch sequence signed.
    pub batch_sequence: u64,
}

impl SignedFloor {
    /// Nothing signed yet: the floor of a profile that started no publication.
    pub const NOTHING: Self = Self {
        bundle_version: 0,
        batch_sequence: 0,
    };

    /// The larger of each field of `self` and `other`: a floor never goes down.
    #[must_use]
    pub const fn raised_to(self, other: Self) -> Self {
        Self {
            bundle_version: larger(self.bundle_version, other.bundle_version),
            batch_sequence: larger(self.batch_sequence, other.batch_sequence),
        }
    }

    /// The record of this floor in its layout.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(self.bundle_version);
        record.put_u64(self.batch_sequence);
        record.finish()
    }

    /// Reads a stored record: exactly 17 bytes, the format byte, and a first
    /// signature at version and sequence 1 or later.
    ///
    /// # Errors
    /// [`SignedFloorError::Layout`] for another length or format byte;
    /// [`SignedFloorError::ZeroNumber`] for a number of 0.
    pub fn decode(record: &[u8]) -> Result<Self, SignedFloorError> {
        let floor = Self::parse(record)?;
        if floor.bundle_version == 0 || floor.batch_sequence == 0 {
            return Err(SignedFloorError::ZeroNumber);
        }
        Ok(floor)
    }

    fn parse(record: &[u8]) -> Result<Self, LayoutError> {
        let mut reader = RecordReader::open_exact(record, FORMAT, RECORD_BYTES)?;
        let floor = Self {
            bundle_version: reader.u64()?,
            batch_sequence: reader.u64()?,
        };
        reader.finish()?;
        Ok(floor)
    }
}

const fn larger(left: u64, right: u64) -> u64 {
    if left >= right { left } else { right }
}

#[cfg(test)]
mod tests;
