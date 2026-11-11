// SPDX-License-Identifier: AGPL-3.0-only
//! The highest bundle version and batch sequence this device signed (ADR 0014
//! sections 2.6 rule (b) and 2.9; spec section 1, decision row "Re-sign window
//! and publication exits").
//!
//! A node keeps one floor per (account, device key) and answers `STALE` for a
//! write at or below it, even after a purge. The device keeps the matching
//! counter, durably, so that a signature above what a node reports starts from
//! what the device really signed and not from what a node says: the node's
//! number is only ever a hint that is bounded by [`RESIGN_WINDOW`](super::exits::RESIGN_WINDOW).
//!
//! # Layout
//!
//! The record `publication.signed.v1` is `u8 format (1) || u64 BE highest bundle
//! version signed || u64 BE highest batch sequence signed`, exactly 17 bytes.
//! Both numbers are at least 1, since the first signature of a device is at
//! version 1. A record of any other shape is
//! [`ProfileError::SignedFloorMalformed`], never read as "no record".
//!
//! # Rules
//!
//! - **It only goes up.** [`SignedFloor::raised_to`] takes the larger of each
//!   field, and a write compares and swaps the exact bytes that were read, so a
//!   lost race is an error and never a lower number.
//! - **It is raised in the transaction that keeps the signed bytes**, before the
//!   first request leaves ([`Profile::keep_publication`] and the re-sign of
//!   `exits`), so a stop between the signature and the send never leaves a
//!   signed value above the counter.
//! - **Bootstrap.** A profile that holds no record starts from what it kept: the
//!   bundle version and batch sequence of a publication in progress, or nothing
//!   (`0`) when none was started ([`StoredFloor::read`]).

use pigeon_store::{database::Transaction, error::StoreError};
use zeroize::Zeroizing;

use super::PendingPublication;
use crate::profile::{Profile, ProfileError};

/// The name of the record in the database. Crate-visible so that a test can
/// damage the record by its name.
pub(crate) const SIGNED_FLOOR_RECORD_NAME: &str = "publication.signed.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

/// The exact length of the record: the format byte and two `u64`.
const RECORD_BYTES: usize = 17;

/// What a device has signed so far for its bundle and its batches. Public
/// numbers, no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SignedFloor {
    /// The highest bundle version signed.
    pub(crate) bundle_version: u64,
    /// The highest batch sequence signed.
    pub(crate) batch_sequence: u64,
}

impl SignedFloor {
    /// Nothing signed yet: the floor of a profile that started no publication.
    pub(crate) const NOTHING: Self = Self {
        bundle_version: 0,
        batch_sequence: 0,
    };

    /// The floor of the publication `pending` holds: what was signed in it.
    pub(crate) const fn of(pending: &PendingPublication) -> Self {
        Self {
            bundle_version: pending.bundle.version,
            batch_sequence: pending.batch.sequence,
        }
    }

    /// The larger of each field of `self` and `other`: a floor never goes down.
    pub(crate) const fn raised_to(self, other: Self) -> Self {
        Self {
            bundle_version: max(self.bundle_version, other.bundle_version),
            batch_sequence: max(self.batch_sequence, other.batch_sequence),
        }
    }

    fn encode(self) -> [u8; RECORD_BYTES] {
        let mut record = [0; RECORD_BYTES];
        record[0] = FORMAT;
        record[1..9].copy_from_slice(&self.bundle_version.to_be_bytes());
        record[9..].copy_from_slice(&self.batch_sequence.to_be_bytes());
        record
    }

    /// Reads a stored record: exactly 17 bytes, the format byte, and a first
    /// signature at version and sequence 1 or later.
    pub(crate) fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let malformed = || ProfileError::SignedFloorMalformed;
        let record: &[u8; RECORD_BYTES] = record.try_into().map_err(|_| malformed())?;
        let (&format, numbers) = record.split_first().ok_or_else(malformed)?;
        let (bundle_version, batch_sequence) = numbers.split_at(8);
        let floor = Self {
            bundle_version: u64::from_be_bytes(bundle_version.try_into().map_err(|_| malformed())?),
            batch_sequence: u64::from_be_bytes(batch_sequence.try_into().map_err(|_| malformed())?),
        };
        if format != FORMAT || floor.bundle_version == 0 || floor.batch_sequence == 0 {
            return Err(malformed());
        }
        Ok(floor)
    }
}

const fn max(left: u64, right: u64) -> u64 {
    if left >= right { left } else { right }
}

/// The floor as it stands in the profile, with the exact bytes it was read from,
/// so that the raise is a compare-and-swap of those bytes.
pub(crate) struct StoredFloor {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The floor in force: the record, or the bootstrap value when there is none.
    pub(crate) floor: SignedFloor,
}

impl StoredFloor {
    /// Reads the floor of `profile`. A profile without the record has
    /// `bootstrap`: the floor of the publication in progress it kept, or
    /// [`SignedFloor::NOTHING`].
    ///
    /// # Errors
    /// [`ProfileError::SignedFloorMalformed`] for a record that is not exactly
    /// what the SDK writes; [`ProfileError::Store`] when it cannot be read.
    pub(crate) fn read(profile: &Profile, bootstrap: SignedFloor) -> Result<Self, ProfileError> {
        let expected = profile.database.get(SIGNED_FLOOR_RECORD_NAME)?;
        let floor = match &expected {
            Some(record) => SignedFloor::decode(record)?,
            None => bootstrap,
        };
        Ok(Self { expected, floor })
    }

    /// Raises the floor to at least `signed`, inside `transaction`: the stored
    /// bytes are compared and swapped (or inserted when there are none), so
    /// another writer that changed them makes the whole transaction fail.
    ///
    /// # Errors
    /// [`StoreError::PrivatePrekeysChanged`] when the stored bytes are no longer
    /// those that were read (the caller maps every lost compare-and-swap of a
    /// publication to [`ProfileError::PublicationChanged`]); [`StoreError::Sqlite`].
    pub(crate) fn raise_in(
        &self,
        transaction: &Transaction<'_>,
        signed: SignedFloor,
    ) -> Result<(), StoreError> {
        let raised = self.floor.raised_to(signed);
        let written = match &self.expected {
            None => transaction.put_if_absent(SIGNED_FLOOR_RECORD_NAME, &raised.encode())?,
            Some(_) if raised == self.floor => true,
            Some(old) => transaction.replace_if(SIGNED_FLOOR_RECORD_NAME, old, &raised.encode())?,
        };
        if written {
            Ok(())
        } else {
            Err(StoreError::PrivatePrekeysChanged)
        }
    }
}

#[cfg(test)]
mod tests;
