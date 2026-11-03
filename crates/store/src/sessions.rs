// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table: one row per device address (ADR 0011 section 2.6, rules
//! R1 and R2; PS-484).
//!
//! A row is named `session.v1.<address>`, where the address is the
//! [`SessionRecordAddress`] of the device (account, device key hash and device
//! id), and its value is the opaque export of `pigeon-crypto`
//! ([`pigeon_crypto::session::record::ExportedSessionRecord`]): the provenance
//! byte, the address the record belongs to and the libsignal record, **in one
//! value**. The byte has no row or column of its own, so a write that changes
//! the record changes the byte in the same statement, and no code path can
//! update one without the other (R2).
//!
//! The store keeps bytes and checks none of them: `Session::import_record`
//! refuses a value with a missing or unknown byte, another device's address, a
//! cut or non-canonical record, and such a row counts as no record. The row name
//! is derived from the address and nothing else; a record copied into the row of
//! another device is refused by the address field it carries.
//!
//! Two views, because the commit of a session is a compare-and-swap that must
//! read and write in one transaction (`Session::commit_record`):
//!
//! - [`SessionTable`] reads through a [`Database`]; it is the lookup the open of
//!   a first message uses (`StoredSessions`), and it **refuses every write**, so
//!   an open can never store a session;
//! - [`SessionRows`] reads and writes through the [`Transaction`] of the caller,
//!   so the commit shares the transaction with the contact and the prekey record
//!   (step 6 of the decrypt-then-bind order).
//!
//! `read_record` answers `Ok(None)` only for a missing row; any failure to read
//! is an error and never an empty answer (a stored record that is only
//! unreadable must not make the next send start a new session). Nothing here
//! logs, formats or returns a row: [`SessionStoreFailure`] says only that the
//! store failed.
//!
//! The rows live in the `SQLCipher` database and nowhere else, and a deleted
//! row is overwritten by `secure_delete`. The deletion of the rows of a revoked
//! key belongs to the card that learns the revocation (PS-348), which calls
//! [`delete_key_rows_in`]: one key can hold rows under two device ids, because
//! the join of two lists keeps the lowest id per key, and ADR 0011 section 2.6
//! point 6.5 says every record of the key goes (PS-920).

use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordKeyPrefix, SessionRecordStore,
    SessionStoreFailure,
};

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::StoreError;

/// The prefix of a row name; the address of the device follows.
const NAME_PREFIX: &str = "session.v1.";

/// The byte right after the `.` that ends a [`SessionRecordKeyPrefix`]: the first
/// name after every name that starts with the prefix has it in place of the `.`.
const END_OF_KEY_RANGE: char = '/';

/// The name of the row of `address`. Names are not secret; a test that plants
/// or inspects a row through [`Database::put`] and [`Database::get`] uses it.
#[must_use]
pub fn row_name(address: &SessionRecordAddress) -> String {
    format!("{NAME_PREFIX}{}", address.as_str())
}

/// The record of `address` as the table reads it, `None` for a missing row.
fn read_from(
    reader: &impl RecordWriter,
    address: &SessionRecordAddress,
) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
    let stored = reader
        .get(&row_name(address))
        .map_err(|_| SessionStoreFailure)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-881): the one place a stored session row becomes an exported record; it hands back the bytes Session::commit_record wrote, unchanged (ADR 0011 section 2.6, SL-RULE483 F1)"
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
        let swapped = match RecordWriter::get(self.transaction, &name)
            .map_err(|_| SessionStoreFailure)?
        {
            None => RecordWriter::put_if_absent(self.transaction, &name, record),
            Some(current) => RecordWriter::replace_if(self.transaction, &name, &current, record),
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
/// [`StoreError::Sqlite`].
pub fn delete_in(
    transaction: &Transaction<'_>,
    address: &SessionRecordAddress,
) -> Result<bool, StoreError> {
    transaction.delete(&row_name(address))
}

/// Removes every row of one device key inside `transaction`, under any device
/// id, and returns how many were there (ADR 0011 section 2.6 point 6.5, PS-920).
/// For the card that learns a revocation (PS-348), in the transaction that stores
/// the list.
///
/// A range on the primary key, so its cost does not grow with the table. A row
/// name is `session.v1.`, the prefix and the id. The prefix ends with its `.`,
/// and the byte after `.` is `/`, so the two bounds hold exactly the names that
/// start with it. The range comes only from a [`SessionRecordKeyPrefix`], so this
/// function cannot be aimed at any other name.
///
/// # Errors
///
/// [`StoreError::Sqlite`].
pub fn delete_key_rows_in(
    transaction: &Transaction<'_>,
    prefix: &SessionRecordKeyPrefix,
) -> Result<usize, StoreError> {
    let first = format!("{NAME_PREFIX}{}", prefix.as_str());
    let mut end = first.clone();
    end.pop();
    end.push(END_OF_KEY_RANGE);
    transaction.delete_name_range(&first, &end)
}
