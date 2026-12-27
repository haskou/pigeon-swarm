// SPDX-License-Identifier: AGPL-3.0-only
//! The stored counter of the highest bundle version and batch sequence this
//! device signed (ADR 0014 sections 2.6.1 rule (b) and 2.9; section 8,
//! "Re-sign window and publication exits: values"). The numbers and the rule
//! that it only goes up are `pigeon_core::registration::resign::SignedFloor`;
//! this module reads and writes the record. A write compares and swaps the
//! exact bytes read, so a lost race is an error, never a lower number. It is
//! raised in the transaction that keeps the signed bytes, before the first
//! request leaves, so a stop never leaves a signed value above the counter.
//!
//! A profile that holds private prekeys or a kept publication holds the
//! counter, so a missing one is damage, like a malformed one (ADR 0014 section
//! 2.6.2, "A missing or malformed counter"); only the keep of a first
//! publication starts without it. A caller reads the publication record or the
//! sealed set first and the counter second: in the other order, a first keep of
//! another handle in between would look like damage.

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
    /// The stored bytes, or `None` before the first keep.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The floor in force: the record, or [`SignedFloor::NOTHING`] before the
    /// first keep.
    pub(crate) floor: SignedFloor,
}

impl StoredFloor {
    /// Reads the floor of a `profile` that signed before. Errors:
    /// `RecordMissing` without the record, `StoredRecordMalformed`
    /// (`SignedFloor`) for a record that is not exactly what the SDK writes,
    /// `Store`.
    pub(crate) fn read(profile: &Profile) -> Result<Self, ProfileError> {
        Self::stored(profile)?.ok_or(ProfileError::RecordMissing)
    }

    /// Reads the floor for a keep that replaces the publication record
    /// `replaced`: with neither that record nor a counter, nothing was signed
    /// yet. Errors: as [`Self::read`].
    pub(super) fn read_for_keep(
        profile: &Profile,
        replaced: Option<&[u8]>,
    ) -> Result<Self, ProfileError> {
        match (Self::stored(profile)?, replaced) {
            (Some(stored), _) => Ok(stored),
            (None, None) => Ok(Self {
                expected: None,
                floor: SignedFloor::NOTHING,
            }),
            (None, Some(_)) => Err(ProfileError::RecordMissing),
        }
    }

    /// The floor of the stored record, `None` when there is none.
    fn stored(profile: &Profile) -> Result<Option<Self>, ProfileError> {
        let Some(record) = profile.database.get(SIGNED_FLOOR_RECORD_NAME)? else {
            return Ok(None);
        };
        let floor =
            SignedFloor::decode(&record).map_err(|_| StoredRecord::SignedFloor.malformed())?;
        Ok(Some(Self {
            expected: Some(record),
            floor,
        }))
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
