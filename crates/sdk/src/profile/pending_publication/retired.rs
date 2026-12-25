// SPDX-License-Identifier: AGPL-3.0-only
//! The retired one-time prekeys as the profile keeps them: the record
//! `publication.retired.v1` with the exact bytes it was read from, and the wipe
//! of the keys whose 30 days have passed (ADR 0014 section 8, rows "Re-sign
//! window and publication exits: values" and "O2 re-sign retires the replaced
//! batch keys", and section 2.9). The list, its rules and its layout are
//! `pigeon_core::registration::retired`.
//!
//! A write compares and swaps the exact bytes that were read, so a lost race is
//! [`ProfileError::PublicationChanged`] and nothing is written. An id stamped
//! at `s` leaves the sealed set and the list, in one transaction, at a wipe
//! whose clock shows 30 days or more after `s`; an earlier clock, or one that
//! gives no time, wipes nothing. Which time that clock shows is the rule of the
//! caller (`prekeys::wipe`; ADR 0014 section 2.6.1). A record that is not
//! exactly what the SDK writes is [`ProfileError::StoredRecordMalformed`],
//! never "no record".

use pigeon_core::registration::retired::{RetiredError, RetiredList};
use pigeon_crypto::{clock::Clock, device::DeviceId, registration_id::RegistrationId};
use pigeon_store::{
    database::{Database, Transaction},
    error::{PrekeyError, StoreError},
};
use zeroize::Zeroizing;

use super::exits::publication_changed;
use crate::profile::{ProfileError, StoredRecord, capability::Vault, wall_clock::unix_seconds};

/// The name of the record in the database.
pub(super) const RETIRED_RECORD_NAME: &str = "publication.retired.v1";

/// The error of a retired list that the rules refuse: the malformed-record
/// error of its kind, since the reason names no byte and is not kept.
pub(super) fn malformed(_reason: RetiredError) -> ProfileError {
    StoredRecord::RetiredPrekeys.malformed()
}

/// The list as it stands in the profile, with the exact bytes it was read from,
/// so that a write is a compare-and-swap of those bytes.
pub(in crate::profile) struct StoredRetired {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The list in force: the record, or an empty list when there is none.
    pub(in crate::profile) list: RetiredList,
}

impl StoredRetired {
    /// Reads the list of `database`; a profile without the record retired
    /// nothing. Errors: [`ProfileError::StoredRecordMalformed`] for a record
    /// that is not exactly what the SDK writes, and [`ProfileError::Store`].
    pub(in crate::profile) fn read(database: &Database) -> Result<Self, ProfileError> {
        let expected = database.get(RETIRED_RECORD_NAME)?;
        let list = match &expected {
            Some(record) => RetiredList::decode(record).map_err(malformed)?,
            None => RetiredList::default(),
        };
        Ok(Self { expected, list })
    }

    /// The bytes `new` is written as, or `None` for an empty list. Encoded
    /// before the transaction, so an unwritable list is the typed error, not a
    /// store error. Errors: [`ProfileError::StoredRecordMalformed`] for a list
    /// over the cap.
    pub(super) fn encoded(new: &RetiredList) -> Result<Option<Vec<u8>>, ProfileError> {
        if new.is_empty() {
            Ok(None)
        } else {
            new.encode().map(Some).map_err(malformed)
        }
    }

    /// Writes `new` (as [`Self::encoded`] gave it) inside `transaction` only if
    /// the stored bytes are still those read; an empty list deletes the record.
    /// Errors: [`PrekeyError::PrivatePrekeysChanged`] when they changed,
    /// [`StoreError::BackendFault`].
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
pub(in crate::profile) struct WipedDevice<'a> {
    /// The vault that holds the key the set is sealed under.
    pub(in crate::profile) vault: &'a Vault,
    /// The registration id of the device.
    pub(in crate::profile) registration_id: RegistrationId,
    /// The device id of the device.
    pub(in crate::profile) device_id: DeviceId,
}

/// Wipes every retired one-time prekey whose 30 days have passed at `clock`:
/// its private half leaves the sealed set and its id the list, in one
/// transaction. The open made every held id a used id, so a wiped id is never
/// drawn again; a clock with no time wipes nothing.
///
/// # Errors
/// A damaged list, `PublicationChanged`, or the sealed-set errors; nothing is
/// wiped.
pub(in crate::profile) fn wipe_due(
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
    let Some(held) =
        device
            .vault
            .sealed_prekeys(database, device.registration_id, device.device_id)?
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
            device.vault.replace_prekeys_in(
                transaction,
                device.registration_id,
                device.device_id,
                &held.sealed,
                &prekeys,
            )?;
            stored.write_in(transaction, record.as_deref())
        })
        .map_err(publication_changed)
}

/// Stamps every key at stamp 0, one that waits for its publication, with `now` (Unix seconds): for
/// a device that publishes nothing any more. A stamp that is there stays.
///
/// # Errors
/// As [`wipe_due`]; nothing is stamped.
pub(in crate::profile) fn stamp_unpublished(
    database: &Database,
    device: &WipedDevice<'_>,
    now: u64,
) -> Result<(), ProfileError> {
    let stored = StoredRetired::read(database)?;
    let held = device
        .vault
        .sealed_prekeys(database, device.registration_id, device.device_id)?
        .map(|held| held.prekeys.one_time_prekey_ids())
        .unwrap_or_default();
    let stamped = stored.list.stamped(now, &held);
    if stamped == stored.list {
        return Ok(());
    }
    write_list(database, &stored, &stamped)
}

/// Sets every stamp that is later than `now` (Unix seconds) to `now`. A key at stamp 0 stays there.
///
/// # Errors
/// A damaged list, `PublicationChanged` or [`ProfileError::Store`]; no stamp changes.
pub(in crate::profile) fn bring_back_stamps(
    database: &Database,
    now: u64,
) -> Result<(), ProfileError> {
    let stored = StoredRetired::read(database)?;
    let brought_back = stored.list.with_no_stamp_after(now);
    if brought_back == stored.list {
        return Ok(());
    }
    write_list(database, &stored, &brought_back)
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
