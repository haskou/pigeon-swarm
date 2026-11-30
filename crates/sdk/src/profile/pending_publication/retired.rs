// SPDX-License-Identifier: AGPL-3.0-only
//! The retired one-time prekeys as the profile keeps them: the record
//! `publication.retired.v1` with the exact bytes it was read from, and the wipe
//! of the keys whose 30 days have passed (spec section 1, decision rows
//! "Re-sign window and publication exits" and "O2 re-sign retires the replaced
//! batch keys"; ADR 0014 section 2.9). The list, its rules and its layout are
//! `pigeon_core::registration::retired`.
//!
//! - **A write compares and swaps the exact bytes that were read**, so a lost
//!   race is [`ProfileError::PublicationChanged`] and nothing is written.
//! - **The wipe** runs at the step after an open's mailbox and intro reads and
//!   refills (`Profile::settle_prekey_custody`; every held id was made a used
//!   id when the profile opened): an id stamped at `s` leaves the sealed set
//!   and the list, in one transaction, at the first such step at or after `s +
//!   30 days`. A clock earlier than that wipes nothing, and a clock that gives
//!   no time wipes nothing.
//! - A record that is not exactly what the SDK writes is
//!   [`ProfileError::StoredRecordMalformed`] (`RetiredPrekeys`), never read as
//!   "no record".

use pigeon_core::registration::retired::{RetiredError, RetiredList};
use pigeon_crypto::{
    clock::Clock, device::DeviceId, local_protection::RootKey, registration_id::RegistrationId,
};
use pigeon_store::{
    database::{Database, Transaction},
    error::{PrekeyError, StoreError},
    private_prekeys,
};
use zeroize::Zeroizing;

use super::exits::publication_changed;
use crate::profile::{ProfileError, StoredRecord, wall_clock::unix_seconds};

/// The name of the record in the database.
pub(super) const RETIRED_RECORD_NAME: &str = "publication.retired.v1";

/// The error of a retired list that the rules refuse: the malformed-record
/// error of its kind, since the reason names no byte and is not kept.
pub(super) fn malformed(_reason: RetiredError) -> ProfileError {
    StoredRecord::RetiredPrekeys.malformed()
}

/// The list as it stands in the profile, with the exact bytes it was read from,
/// so that a write is a compare-and-swap of those bytes.
pub(super) struct StoredRetired {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The list in force: the record, or an empty list when there is none.
    pub(super) list: RetiredList,
}

impl StoredRetired {
    /// Reads the list of `database`. A profile without the record retired
    /// nothing.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] (`RetiredPrekeys`) for a record that
    /// is not exactly what the SDK writes; [`ProfileError::Store`].
    pub(super) fn read(database: &Database) -> Result<Self, ProfileError> {
        let expected = database.get(RETIRED_RECORD_NAME)?;
        let list = match &expected {
            Some(record) => RetiredList::decode(record).map_err(malformed)?,
            None => RetiredList::default(),
        };
        Ok(Self { expected, list })
    }

    /// The bytes `new` is written as, or `None` for an empty list (no record).
    /// Encoded before the transaction, so a list that cannot be written is the
    /// typed error and not a store error.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] (`RetiredPrekeys`) for a list over
    /// the cap.
    pub(super) fn encoded(new: &RetiredList) -> Result<Option<Vec<u8>>, ProfileError> {
        if new.is_empty() {
            Ok(None)
        } else {
            new.encode().map(Some).map_err(malformed)
        }
    }

    /// Writes `new` (as [`Self::encoded`] gave it) inside `transaction`, only
    /// if the stored bytes are still those that were read: an empty list
    /// deletes the record.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when the stored bytes changed (the
    /// caller maps it to [`ProfileError::PublicationChanged`]);
    /// [`StoreError::Sqlite`].
    pub(super) fn write_in(
        &self,
        transaction: &Transaction<'_>,
        new: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let written = match (&self.expected, new) {
            (None, None) => transaction.get(RETIRED_RECORD_NAME)?.is_none(),
            (None, Some(new)) => transaction.put_if_absent(RETIRED_RECORD_NAME, new)?,
            (Some(old), Some(new)) => transaction.replace_if(RETIRED_RECORD_NAME, old, new)?,
            (Some(old), None) => {
                // The transaction holds the write lock, so the record read here
                // is the one the delete removes.
                transaction
                    .get(RETIRED_RECORD_NAME)?
                    .is_some_and(|stored| stored.as_slice() == old.as_slice())
                    && transaction.delete(RETIRED_RECORD_NAME)?
            }
        };
        if written {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    }
}

/// The device a wipe works on: the keys and ids its sealed set is bound to.
pub(super) struct WipedDevice<'a> {
    /// The root key the set is sealed under.
    pub(super) root_key: &'a RootKey,
    /// The registration id of the device.
    pub(super) registration_id: RegistrationId,
    /// The device id of the device.
    pub(super) device_id: DeviceId,
}

/// Wipes every retired one-time prekey whose 30 days have passed at the time
/// of `clock`: its private half leaves the sealed set and its id leaves the
/// list, in one transaction. Called by `Profile::settle_prekey_custody`, after
/// every held id was made a used id, so a wiped id is never drawn again.
///
/// A clock that gives no time (before 1970), or one before every due time
/// (1970 itself included: no stamp is due at 0 s), wipes nothing and keeps the
/// list.
///
/// # Errors
/// [`ProfileError::StoredRecordMalformed`] for a damaged `RetiredPrekeys` list
/// (nothing is wiped); [`ProfileError::PublicationChanged`] when the set
/// or the list changed between the read and the write; the errors of opening
/// and writing the sealed set.
pub(super) fn wipe_due(
    database: &Database,
    device: &WipedDevice<'_>,
    clock: &dyn Clock,
) -> Result<(), ProfileError> {
    let stored = StoredRetired::read(database)?;
    let Ok(now) = unix_seconds(clock) else {
        return Ok(());
    };
    let due = stored.list.due_at(now);
    if due.is_empty() {
        return Ok(());
    }
    let Some(held) = private_prekeys::load_with_seal(
        database,
        device.root_key,
        device.registration_id,
        device.device_id,
    )?
    else {
        // No set holds any of them: the list goes.
        return write_list(database, &stored, &RetiredList::default());
    };
    let mut prekeys = held.prekeys;
    for id in &due {
        prekeys.remove_one_time_prekey(*id);
    }
    let left = stored
        .list
        .clone()
        .held_only(&prekeys.one_time_prekey_ids());
    let record = StoredRetired::encoded(&left)?;
    database
        .transaction(|transaction| {
            private_prekeys::replace_in(
                transaction,
                device.root_key,
                device.registration_id,
                device.device_id,
                &held.sealed,
                &prekeys,
            )?;
            stored.write_in(transaction, record.as_deref())
        })
        .map_err(publication_changed)
}

fn write_list(
    database: &Database,
    stored: &StoredRetired,
    new: &RetiredList,
) -> Result<(), ProfileError> {
    let record = StoredRetired::encoded(new)?;
    database
        .transaction(|transaction| stored.write_in(transaction, record.as_deref()))
        .map_err(publication_changed)
}

#[cfg(test)]
mod tests;
