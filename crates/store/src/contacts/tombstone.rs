// SPDX-License-Identifier: AGPL-3.0-only
//! The tombstone of a deleted contact: what a profile keeps of an account after the user deleted
//! it, so a later record of that account cannot go below what the profile already held.
//!
//! One record per deleted account, `contact.tombstone.v1.<account id, 64 hex digits>`, written
//! only by [`delete_in`] in the transaction that removes `contact.v1.<account id>`: an account has
//! the contact record or the tombstone, never both. The tombstone keeps the two version floors,
//! the checkpoint floor and count and the revoked device keys with their `added_at`; the signed
//! records, the pin and the reload guard are gone, because the account id is the hash of the
//! identity keys and so pins them. The first write of the contact record of the account again
//! must go forward from it ([`Tombstone::admits`]) and removes it in the same transaction; a
//! contact beside a tombstone is a damaged profile and is refused, never repaired. Layout, caps
//! and reasons: ADR 0011 section 2.6.7, module notes of `contacts.rs`, "The tombstone".

use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::{StoredReloadState, StoredRevocations};
use pigeon_store_charter::StoreCharter;

use super::checkpoint::{KeyAddedAt, is_followed_by_keeping};
use super::revoked::{KEY_LEN, MAX_REVOKED_KEYS, RevokedKey};
use super::{ContactRecord, account_hex, record_name};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a tombstone name; the account id in lower-case hex follows. It does not start
/// with the prefix of a contact record, so no listing of contacts sees a tombstone.
pub(crate) const NAME_PREFIX: &str = "contact.tombstone.v1.";

/// The one format byte this build writes and reads.
const FORMAT: u8 = 0x01;
/// Width of a stored version, of the checkpoint floor and of an `added_at`.
const VERSION_LEN: usize = 8;
/// Bytes before the first revoked key: the format, both version floors, the checkpoint floor, the
/// compacted count and the revoked key count.
const HEADER_LEN: usize = 1 + 3 * VERSION_LEN + 4 + 2;
/// Width of one revoked key: the device id, the key and its `added_at`.
const ENTRY_LEN: usize = 1 + KEY_LEN + VERSION_LEN;
/// The largest tombstone: the header and [`MAX_REVOKED_KEYS`] keys. A longer value is refused
/// before any field is read.
pub const MAX_TOMBSTONE_BYTES: usize = HEADER_LEN + MAX_REVOKED_KEYS * ENTRY_LEN;

/// What a profile keeps of a deleted contact. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct Tombstone {
    identity_doc_version: u64,
    device_list_version: u64,
    /// The revoked keys and the checkpoint of those keys, with no reload guard.
    state: StoredReloadState,
}

impl Tombstone {
    /// The tombstone of `record`: its two versions, its revoked keys and the checkpoint of those
    /// keys. The signed bytes, the pin and the reload guard are not kept.
    fn of(record: &ContactRecord) -> Result<Self, StoreError> {
        let held = &record.state;
        let revoked = held.revocations().entries().to_vec();
        let kept: Vec<KeyAddedAt> = revoked
            .iter()
            .filter_map(|(_, key)| held.checkpoint().added_at(key).map(|at| (*key, at)))
            .collect();
        let state = StoredReloadState::from_store(
            held.account_id(),
            revoked,
            None,
            held.checkpoint().floor(),
            held.checkpoint().compacted_count(),
            kept,
            &StoreCharter::mint(),
        )
        .map_err(|_| malformed())?;
        Ok(Self {
            identity_doc_version: record.identity_doc.version,
            device_list_version: record.device_list.version,
            state,
        })
    }

    /// Whether `record` may be the contact of this account again: neither version is below the
    /// tombstone's (equal is allowed), the floor and the count are not lower, and every revoked
    /// key is held by `record` unless its floor revokes it. The rule of a replaced contact
    /// (`ContactRecord::is_followed_by`) without the pin, which the account id gives, and without
    /// equal bytes; nothing is merged into `record`.
    fn admits(&self, record: &ContactRecord) -> bool {
        record.identity_doc.version >= self.identity_doc_version
            && record.device_list.version >= self.device_list_version
            && is_followed_by_keeping(
                (self.revoked_keys(), self.state.checkpoint()),
                (record.revoked_keys(), record.state.checkpoint()),
            )
    }

    /// The version the `IdentityDoc` of the account never goes below.
    #[must_use]
    pub const fn identity_doc_version(&self) -> u64 {
        self.identity_doc_version
    }

    /// The version the `DeviceList` of the account never goes below.
    #[must_use]
    pub const fn device_list_version(&self) -> u64 {
        self.device_list_version
    }

    /// The floor of the joined list; 0 when no compaction reached it.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.state.checkpoint().floor()
    }

    /// The compacted count of the joined list.
    #[must_use]
    pub const fn compacted_count(&self) -> u32 {
        self.state.checkpoint().compacted_count()
    }

    /// The revoked device keys, in ascending key order.
    #[must_use]
    pub fn revoked_keys(&self) -> &[RevokedKey] {
        self.state.revocations().entries()
    }

    /// The revoked set as the type a contact of the account added again is rebuilt with: the
    /// account it belongs to is the deleted one.
    #[must_use]
    pub const fn revocations(&self) -> &StoredRevocations {
        self.state.revocations()
    }

    /// The `added_at` kept for the revoked `key`; `None` for any other key.
    #[must_use]
    pub fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.state.checkpoint().added_at(key)
    }

    /// The stored form: exactly `HEADER_LEN + ENTRY_LEN * n` bytes.
    fn encode(&self) -> Vec<u8> {
        let revoked = self.revoked_keys();
        let mut out = RecordWriter::new(FORMAT);
        out.put_u64(self.identity_doc_version);
        out.put_u64(self.device_list_version);
        out.put_u64(self.floor());
        out.put_u32(self.compacted_count());
        // At most `MAX_REVOKED_KEYS`, which `StoredRevocations` checked and fits a `u16`.
        out.put_u16(u16::try_from(revoked.len()).unwrap_or(u16::MAX));
        for (device_id, key) in revoked {
            out.put_u8(device_id.get());
            out.put(&key.serialize());
            out.put_u64(self.added_at(key).unwrap_or(0));
        }
        out.finish()
    }

    /// The tombstone of `account_id` that a stored value holds: the length is checked first, then
    /// every field, and nothing may follow the last key.
    fn decode(value: &[u8], account_id: &AccountId) -> Result<Self, StoreError> {
        if value.len() > MAX_TOMBSTONE_BYTES {
            return Err(malformed());
        }
        let layout = |_| malformed();
        let mut reader = RecordReader::open(value, FORMAT).map_err(layout)?;
        let identity_doc_version = reader.u64().map_err(layout)?;
        let device_list_version = reader.u64().map_err(layout)?;
        let floor = reader.u64().map_err(layout)?;
        let compacted_count = reader.u32().map_err(layout)?;
        let count = usize::from(reader.u16().map_err(layout)?);
        if count > MAX_REVOKED_KEYS {
            return Err(malformed());
        }
        let mut revoked = Vec::with_capacity(count);
        let mut added_at = Vec::with_capacity(count);
        for _ in 0..count {
            let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
            let key = DeviceAuthPublicKey::from_serialized(reader.take(KEY_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
            added_at.push((key, reader.u64().map_err(layout)?));
            revoked.push((device_id, key));
        }
        reader.finish().map_err(layout)?;
        let state = StoredReloadState::from_store(
            account_id,
            revoked,
            None,
            floor,
            compacted_count,
            added_at,
            &StoreCharter::mint(),
        )
        .map_err(|_| malformed())?;
        Ok(Self {
            identity_doc_version,
            device_list_version,
            state,
        })
    }
}

/// The one error every unreadable or inconsistent tombstone gives.
const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactTombstoneMalformed)
}

/// The name of the tombstone of `account_id`.
fn tombstone_name(account_id: &AccountId) -> String {
    format!("{NAME_PREFIX}{}", account_hex(account_id))
}

/// The tombstone held for `account_id`, or `None` when the account was not deleted.
///
/// # Errors
///
/// [`ContactError::ContactTombstoneMalformed`] for a value that is not exactly what [`delete_in`]
/// writes (it is never read as "no tombstone"); [`StoreError::BackendFault`].
pub fn load_tombstone(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<Tombstone>, StoreError> {
    read_tombstone(database, account_id)
}

/// [`load_tombstone`] through any reader of records, so a transaction reads its own writes.
pub(super) fn read_tombstone(
    reader: &impl RawRecords,
    account_id: &AccountId,
) -> Result<Option<Tombstone>, StoreError> {
    reader
        .get(&tombstone_name(account_id))?
        .map(|value| Tombstone::decode(&value, account_id))
        .transpose()
}

/// Refuses the contact record of `account_id` when a tombstone stands beside it, whatever the
/// tombstone holds: it is not decoded, so no key of it is checked.
///
/// # Errors
///
/// [`ContactError::ContactTombstoneMalformed`] for a tombstone; [`StoreError::BackendFault`].
pub(super) fn refuse_beside_tombstone(
    reader: &impl RawRecords,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    if reader.get(&tombstone_name(account_id))?.is_some() {
        return Err(malformed());
    }
    Ok(())
}

/// The check before the first write of the contact record of `account_id` in `transaction`;
/// whether a tombstone is held, to be removed by [`remove_tombstone`] once the record is written.
/// An account without a tombstone is admitted as it is.
///
/// # Errors
///
/// [`ContactError::ContactTombstoneMalformed`] for a tombstone that does not read back and for a
/// contact record already held beside it; [`ContactError::ContactNotNewer`] when the tombstone does
/// not admit `new`; [`StoreError::BackendFault`]. Nothing is written.
pub(super) fn admit_first_write(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    new: &ContactRecord,
) -> Result<bool, StoreError> {
    let Some(tombstone) = read_tombstone(transaction, account_id)? else {
        return Ok(false);
    };
    if transaction.get(&record_name(account_id))?.is_some() {
        return Err(malformed());
    }
    if tombstone.admits(new) {
        Ok(true)
    } else {
        Err(StoreError::Contact(ContactError::ContactNotNewer))
    }
}

/// Removes the tombstone of `account_id` in the transaction that wrote its contact record again.
pub(super) fn remove_tombstone(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &tombstone_name(account_id)).map(drop)
}

/// Whether [`delete_in`] can write the tombstone of `account_id`: its reads, every device key of
/// the contact included, and no write. A removal that must refuse a damaged contact before its
/// first write calls it.
///
/// # Errors
///
/// As [`delete_in`].
pub(crate) fn check_deletable_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    tombstone_to_write_in(transaction, account_id).map(drop)
}

/// The tombstone of the stored contact of `account_id`, which has none yet: the reads of
/// [`delete_in`].
fn tombstone_to_write_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<Tombstone, StoreError> {
    let held = transaction
        .get(&record_name(account_id))?
        .map(|record| ContactRecord::decode(&record, account_id))
        .transpose()?;
    let tombstone = read_tombstone(transaction, account_id)?;
    let Some(record) = held else {
        return Err(StoreError::Contact(ContactError::ContactUnknown));
    };
    if tombstone.is_some() {
        return Err(malformed());
    }
    Tombstone::of(&record)
}

/// Replaces the contact record of `account_id` by its tombstone, in the caller's transaction: the
/// record is read, its tombstone is written and the record is deleted, so the account holds one of
/// the two before and after.
///
/// # Errors
///
/// [`ContactError::ContactUnknown`] when the account has no contact record (a tombstone only is no
/// contact); [`ContactError::ContactMalformed`] for a record that does not read back;
/// [`ContactError::ContactTombstoneMalformed`] when a tombstone is held beside the record or the
/// tombstone to write is not one; [`StoreError::BackendFault`]. Nothing is written then.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    let tombstone = tombstone_to_write_in(transaction, account_id)?;
    let created = RawRecords::put_if_absent(
        transaction,
        &tombstone_name(account_id),
        &tombstone.encode(),
    )?;
    if !created {
        return Err(malformed());
    }
    RawRecords::delete(transaction, &record_name(account_id))?;
    Ok(())
}

#[cfg(test)]
mod tests;
