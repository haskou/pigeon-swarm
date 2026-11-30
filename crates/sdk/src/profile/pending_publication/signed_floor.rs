// SPDX-License-Identifier: AGPL-3.0-only
//! The stored counter of the highest bundle version and batch sequence this
//! device signed (ADR 0014 sections 2.6 rule (b) and 2.9; spec section 1,
//! decision row "Re-sign window and publication exits"). The numbers, the
//! layout of the record and the rule that it only goes up are
//! `pigeon_core::registration::resign::SignedFloor`; this module reads and
//! writes the record.
//!
//! # Rules
//!
//! - **A write compares and swaps the exact bytes that were read**, so a lost
//!   race is an error and never a lower number.
//! - **It is raised in the transaction that keeps the signed bytes**, before
//!   the first request leaves ([`Profile::keep_publication`] and the re-sign of
//!   `exits`), so a stop between the signature and the send never leaves a
//!   signed value above the counter.
//! - **Bootstrap.** A profile that holds no record starts from what it kept:
//!   the bundle version and batch sequence of a publication in progress, or
//!   nothing (`0`) when none was started ([`StoredFloor::read`]).
//! - A record of any other shape is [`ProfileError::StoredRecordMalformed`]
//!   (`SignedFloor`), never read as "no record".

use pigeon_core::registration::resign::SignedFloor;
use pigeon_store::{
    database::Transaction,
    error::{PrekeyError, StoreError},
};
use zeroize::Zeroizing;

use super::PendingPublication;
use crate::profile::{Profile, ProfileError, StoredRecord};

/// The name of the record in the database. Crate-visible so that a test can
/// damage the record by its name.
pub(crate) const SIGNED_FLOOR_RECORD_NAME: &str = "publication.signed.v1";

impl PendingPublication {
    /// The floor of this publication: what was signed in it.
    pub(super) const fn signed_floor(&self) -> SignedFloor {
        SignedFloor {
            bundle_version: self.bundle.version,
            batch_sequence: self.batch.sequence,
        }
    }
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
    /// [`ProfileError::StoredRecordMalformed`] (`SignedFloor`) for a record that
    /// is not exactly what the SDK writes; [`ProfileError::Store`] when it cannot
    /// be read.
    pub(crate) fn read(profile: &Profile, bootstrap: SignedFloor) -> Result<Self, ProfileError> {
        let expected = profile.database.get(SIGNED_FLOOR_RECORD_NAME)?;
        let floor = match &expected {
            Some(record) => {
                SignedFloor::decode(record).map_err(|_| StoredRecord::SignedFloor.malformed())?
            }
            None => bootstrap,
        };
        Ok(Self { expected, floor })
    }

    /// Raises the floor to at least `signed`, inside `transaction`: the stored
    /// bytes are compared and swapped (or inserted when there are none), so
    /// another writer that changed them makes the whole transaction fail.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when the stored bytes are no longer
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
            Some(old) => transaction.replace_if(SIGNED_FLOOR_RECORD_NAME, old, &raised.encode())?,
        };
        if written {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    }
}

#[cfg(test)]
mod tests;
