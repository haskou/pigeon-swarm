// SPDX-License-Identifier: AGPL-3.0-only
//! The custody ledger of the one-time prekeys as it stands in the profile: the
//! record `prekeys.custody.v1` read pruned to the held keys, and written as a
//! compare-and-swap of the bytes that were read (ADR 0014 section 2.6.1; spec
//! 4.9.9, "Retired one-time keys"). The ledger, its rules and its layout are
//! `pigeon_core::registration::custody`; this module only keeps them in the
//! store.
//!
//! A record that is not exactly what the writer produces is [`damaged`], never
//! read as "no record"; so is a ledger the rules refuse to write ([`refused`]).
//! The entries of the paths that sign a batch outside a refill are in `entry`.

use pigeon_core::registration::custody::{Ledger, LedgerError};
use pigeon_store::{
    database::{Database, Transaction},
    error::{PrekeyError, StoreError},
};
use zeroize::Zeroizing;

use crate::profile::{ProfileError, StoredRecord};

mod entry;

/// The name of the record in the database.
pub(super) const LEDGER_RECORD_NAME: &str = "prekeys.custody.v1";

/// The error of a damaged ledger: local corruption, never "no record".
pub(super) const fn damaged() -> ProfileError {
    StoredRecord::CustodyLedger.malformed()
}

/// The error of a ledger or a record that the rules of the ledger refuse: the
/// damaged-ledger error, since the reason names no byte and is not kept.
pub(super) fn refused(_reason: LedgerError) -> ProfileError {
    damaged()
}

/// Whether `error` is the error of a damaged ledger.
#[cfg(test)]
pub(super) const fn is_damaged(error: &ProfileError) -> bool {
    matches!(
        error,
        ProfileError::StoredRecordMalformed(StoredRecord::CustodyLedger)
    )
}

/// The ledger as it stands in the profile, with the exact bytes it was read
/// from, so that a write is a compare-and-swap of those bytes.
pub(super) struct StoredLedger {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The ledger pruned to `keep`.
    pub(super) ledger: Ledger,
}

impl StoredLedger {
    /// Reads the ledger of `database`, pruned to the ids of `keep` (the held
    /// keys that are not retired).
    ///
    /// # Errors
    /// [`damaged`] for a record that is not exactly what the SDK writes;
    /// [`ProfileError::Store`].
    pub(super) fn read(database: &Database, keep: &[u32]) -> Result<Self, ProfileError> {
        let expected = database.get(LEDGER_RECORD_NAME)?;
        let ledger = match &expected {
            Some(record) => Ledger::decode(record).map_err(refused)?.pruned_to(keep),
            None => Ledger::default(),
        };
        Ok(Self { expected, ledger })
    }

    /// The bytes `new` is written as, or `None` for an empty ledger (no
    /// record). Encoded before the transaction.
    ///
    /// # Errors
    /// [`damaged`] for a ledger over the cap or one that cannot be encoded.
    pub(super) fn encoded(new: &Ledger) -> Result<Option<Vec<u8>>, ProfileError> {
        if new.is_empty() {
            Ok(None)
        } else {
            new.encode().map(Some).map_err(refused)
        }
    }

    /// Writes `new` (as [`Self::encoded`] gave it) inside `transaction`, only
    /// if the stored bytes are still those that were read; an empty ledger
    /// deletes the record.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when the stored bytes changed (the
    /// caller maps it to `ProfileError::PublicationChanged`); [`StoreError::Sqlite`].
    pub(super) fn write_in(
        &self,
        transaction: &Transaction<'_>,
        new: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let written = match (&self.expected, new) {
            (None, None) => transaction.get(LEDGER_RECORD_NAME)?.is_none(),
            (None, Some(new)) => transaction.put_if_absent(LEDGER_RECORD_NAME, new)?,
            (Some(old), Some(new)) => transaction.replace_if(LEDGER_RECORD_NAME, old, new)?,
            (Some(old), None) => {
                // The transaction holds the write lock, so the record read here
                // is the one the delete removes.
                transaction
                    .get(LEDGER_RECORD_NAME)?
                    .is_some_and(|stored| stored.as_slice() == old.as_slice())
                    && transaction.delete(LEDGER_RECORD_NAME)?
            }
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
