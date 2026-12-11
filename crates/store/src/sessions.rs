// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table: one row per device address (ADR 0011 section 2.6, rules R1 and R2).
//!
//! A row `session.v1.<address>` holds the opaque export of `pigeon-crypto`
//! ([`pigeon_crypto::session::record::ExportedSessionRecord`]): the provenance byte, the address
//! and the libsignal record in one value, so no write changes one without the other (R2). The
//! store keeps bytes and checks none; `Session::import_record` refuses a bad one and such a row
//! counts as no record.
//! Views: [`SessionTable`] (read only, so an open can never store a session), [`SessionRows`]
//! (reads and writes in the caller's [`Transaction`], step 6 of decrypt-then-bind) and
//! [`HeldSessionKeys`] (the accounts and keys that have rows, from the names alone).
//! `read_record` answers `Ok(None)` only for a missing row; a read failure is an error, never an
//! empty answer. Nothing here logs, formats or returns a row. The rows live only in `SQLCipher`.
//! [`delete_key_rows_in`] removes every row of a revoked key (one key can hold rows under two
//! ids; merge list, point 6.5). The address format is `pigeon-crypto`'s. Notes: ADR 0011
//! section 2.6.7, `sessions.rs`.

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordKeyPrefix, SessionRecordStore,
    SessionStoreFailure, StoredAddressKey,
};

use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// The prefix of a row name; the address of the device follows. Every name that
/// starts with it is closed to the generic writers.
///
/// The first byte of a stored session value says how far the session was
/// verified, and `Session::import_record` takes the byte as it finds it. A
/// generic writer that could store `session.v1.<address>` could plant a row that
/// imports as send-ready without the device-list fetch that rule R3 demands
/// (ADR 0011 section 2.6). Only [`SessionRows`] (through
/// `Session::commit_record`) and [`plant_row_for_a_test`] write these names. The
/// comparison is byte-exact: `SESSION.V1.x` is another name, which
/// [`SessionTable`] never reads (R1).
pub(crate) const NAME_PREFIX: &str = "session.v1.";

/// The name of the row of `address`. Names are not secret; a test that inspects
/// a row through [`Database::get`] uses it. [`Database::put`] and the other
/// generic writers refuse this name: a test plants a row with
/// [`plant_row_for_a_test`].
#[must_use]
pub fn row_name(address: &SessionRecordAddress) -> String {
    format!("{NAME_PREFIX}{}", address.as_str())
}

/// Stores `value` under `name` in `database` without the check of
/// [`Database::put`], so a test can plant a row the sessions table would never
/// write (a damaged value, a send-ready byte, a neighbour name).
///
/// For tests only. It is a public function because the `sdk` tests plant rows
/// too and the store has no test-support feature. The crate clippy files of
/// `pigeon-sdk` and `pigeon-store` ban it and allow it at reviewed sites only.
/// No other crate has an allowed edge to the store (`tools/guards` rules, ADR
/// 0004), so none needs the entry; a new edge to the store adds the clippy
/// entry too.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn plant_row_for_a_test(
    database: &Database,
    name: &str,
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, name, value)
}

/// The record of `address` as the table reads it, `None` for a missing row.
fn read_from(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
    let stored = reader
        .get(&row_name(address))
        .map_err(|_| SessionStoreFailure)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0011 section 2.6): the one place a stored session row becomes an exported record; it hands back the bytes Session::commit_record wrote, unchanged"
    )]
    let record = stored.map(ExportedSessionRecord::from_stored_bytes);
    Ok(record)
}

/// The sessions of a [`Database`], read only. Every write is refused.
pub struct SessionTable<'database> {
    database: &'database Database,
}

impl<'database> SessionTable<'database> {
    /// The sessions of `database`.
    #[must_use]
    pub const fn new(database: &'database Database) -> Self {
        Self { database }
    }
}

impl SessionRecordStore for SessionTable<'_> {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        read_from(self.database, address)
    }

    fn write_record(
        &mut self,
        _address: &SessionRecordAddress,
        _record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        // A read-only view: a commit goes through `SessionRows`, in the
        // transaction that also holds the contact and the prekey record.
        Err(SessionStoreFailure)
    }
}

/// The sessions of one open [`Transaction`]: reads see the transaction's own
/// writes, and a write is stored with the others of the transaction or not at
/// all.
pub struct SessionRows<'transaction, 'connection> {
    transaction: &'transaction Transaction<'connection>,
}

impl<'transaction, 'connection> SessionRows<'transaction, 'connection> {
    /// The sessions as `transaction` sees them.
    #[must_use]
    pub const fn new(transaction: &'transaction Transaction<'connection>) -> Self {
        Self { transaction }
    }
}

impl SessionRecordStore for SessionRows<'_, '_> {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        read_from(self.transaction, address)
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        if record.is_empty() {
            return Err(SessionStoreFailure);
        }
        let name = row_name(address);
        // The transaction holds the write lock from its start, so nothing can
        // change the row between the read and the swap; a swap that still
        // reports a change is a failure, never a silent success.
        let swapped =
            match RawRecords::get(self.transaction, &name).map_err(|_| SessionStoreFailure)? {
                None => RawRecords::put_if_absent(self.transaction, &name, record),
                Some(current) => RawRecords::replace_if(self.transaction, &name, &current, record),
            }
            .map_err(|_| SessionStoreFailure)?;
        if swapped {
            Ok(())
        } else {
            Err(SessionStoreFailure)
        }
    }
}

/// Removes the one row of `address` inside `transaction`; returns whether a row
/// was there. A revocation does not use this: one key can hold rows under two
/// device ids, so it goes through [`delete_key_rows_in`].
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn delete_in(
    transaction: &Transaction<'_>,
    address: &SessionRecordAddress,
) -> Result<bool, StoreError> {
    transaction.delete(&row_name(address))
}

/// Removes every row of one device key inside `transaction`, under any device
/// id, and returns how many were there (ADR 0011 section 2.6, merge list, point 6.5).
/// Called by the caller that learns a revocation, in the transaction that
/// stores the list.
///
/// A range on the primary key, so its cost does not grow with the table. A row
/// name is `session.v1.`, the prefix and the id. The prefix ends with its `.`,
/// and the byte after `.` is `/`, so the two bounds hold exactly the names that
/// start with it. The range comes only from a [`SessionRecordKeyPrefix`], so this
/// function cannot be aimed at any other name.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn delete_key_rows_in(
    transaction: &Transaction<'_>,
    prefix: &SessionRecordKeyPrefix,
) -> Result<usize, StoreError> {
    let (first, end) = range_of_prefix(&format!("{NAME_PREFIX}{}", prefix.as_str()));
    transaction.delete_name_range(&first, &end)
}

/// Removes every session row of every device of `account_id` inside `transaction`, and returns
/// how many were there: a deleted contact keeps no ratchet state (ADR 0011 section 2.6.7, "The
/// tombstone"). A range on the primary key over `session.v1.<account>.`, which holds no row of
/// another account.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn delete_account_rows_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<usize, StoreError> {
    let (first, end) = account_range(account_id);
    transaction.delete_name_range(&first, &end)
}

/// The bytes of every session row of every device of `account_id`, as the backend sums the
/// stored value lengths over the one range of `session.v1.<account>.`: what a stranger's
/// session state costs the profile (ADR 0014 section 2.6.2). Nothing is read into memory.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn account_bytes_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<u64, StoreError> {
    let (first, end) = account_range(account_id);
    RawRecords::sum_value_lengths(transaction, &first, &end)
}

/// The names of the rows of `account_id` lie at or above the first name and below the end: the
/// prefix `session.v1.<account>.` holds no row of another account.
fn account_range(account_id: &AccountId) -> (String, String) {
    let account_part = StoredAddressKey::account_part_of(account_id);
    range_of_prefix(&format!("{NAME_PREFIX}{account_part}."))
}

/// Which accounts and which device keys hold at least one session row, read from
/// the row names in one pass ([`held_session_keys`]). It is a view of names: no
/// row value is read, and it names a contact's devices, so it has no `Debug`. The
/// names are read only through `pigeon-crypto` (`StoredAddressKey`).
pub struct HeldSessionKeys {
    /// `<account>` of every row.
    accounts: BTreeSet<String>,
    /// `<account>.<device key hash>.` of every row: the text of a
    /// [`SessionRecordKeyPrefix`].
    keys: BTreeSet<String>,
}

/// Reads which accounts and device keys hold session rows (ADR 0011 section
/// 2.6, merge list, point 6.5): the start-up sweep asks it before it
/// deletes, so a contact whose account has no session row costs no delete (one
/// pass over the names instead of one range delete per revoked key).
///
/// A name under the table prefix that [`StoredAddressKey::parse`] refuses holds
/// no key and is skipped: no range delete of [`delete_key_rows_in`] can reach
/// it, because every such range is a canonical key prefix of two 64-digit
/// parts.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn held_session_keys(database: &Database) -> Result<HeldSessionKeys, StoreError> {
    let mut held = HeldSessionKeys {
        accounts: BTreeSet::new(),
        keys: BTreeSet::new(),
    };
    for name in database.names_with_prefix(NAME_PREFIX)? {
        let address = name.strip_prefix(NAME_PREFIX).unwrap_or_default();
        let Some(key) = StoredAddressKey::parse(address) else {
            continue;
        };
        held.accounts.insert(key.account_part().to_owned());
        held.keys.insert(key.key_prefix().to_owned());
    }
    Ok(held)
}

impl HeldSessionKeys {
    /// Whether any session row belongs to `account`.
    #[must_use]
    pub fn holds_account(&self, account: &AccountId) -> bool {
        self.accounts
            .contains(&StoredAddressKey::account_part_of(account))
    }

    /// Whether any session row, under any device id, belongs to the key `prefix`
    /// names.
    #[must_use]
    pub fn holds_key(&self, prefix: &SessionRecordKeyPrefix) -> bool {
        self.keys.contains(prefix.as_str())
    }
}

#[cfg(test)]
mod tests;
