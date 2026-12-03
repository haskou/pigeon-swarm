// SPDX-License-Identifier: AGPL-3.0-only
//! The stored counter of the highest bundle version and batch sequence this
//! device signed (ADR 0014 sections 2.6.1 rule (b) and 2.9; section 8,
//! "Re-sign window and publication exits: values"). The numbers and the rule
//! that it only goes up are `pigeon_core::registration::resign::SignedFloor`;
//! this module reads and writes the record. A write compares and swaps the
//! exact bytes read, so a lost race is an error, never a lower number. It is
//! raised in the transaction that keeps the signed bytes, before the first
//! request leaves, so a stop never leaves a signed value above the counter. No
//! record starts from the kept publication, or `0`; another shape is
//! `StoredRecordMalformed`.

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
    /// Reads the floor of `profile`; a profile without the record has
    /// `bootstrap`: the floor of the publication in progress it kept, or
    /// [`SignedFloor::NOTHING`]. Errors: `StoredRecordMalformed`
    /// (`SignedFloor`) for a record that is not exactly what the SDK writes,
    /// `Store`.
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
    /// bytes are compared and swapped (or inserted), so another writer that
    /// changed them makes the transaction fail with `PrivatePrekeysChanged`
    /// (the caller maps every lost swap to `PublicationChanged`).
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
