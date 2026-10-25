// SPDX-License-Identifier: AGPL-3.0-only
//! Several record writes that commit together or not at all (PS-482).
//!
//! [`Database::transaction`] opens one `SQLite` write transaction, hands the
//! caller a [`Transaction`] to write through, and commits only if the caller's
//! closure returns `Ok`. Any error, including a lost compare-and-swap, drops
//! the transaction and rolls back every write the closure made, so a caller can
//! store a contact and spend a prekey in one step: either both are stored or
//! neither is. The writes are the same two statements as the single-record
//! ones (`put_if_absent`, `replace_if`); reads stay on [`Database`], before the
//! transaction, because the compare-and-swap checks them again.
//!
//! The transaction is `IMMEDIATE`: it takes the write lock at once, so a second
//! handle or process waits for the driver's busy timeout instead of failing at
//! the first write after a long closure. No schema or record format changes.

use rusqlite::{Connection, TransactionBehavior};

use super::{Database, put_if_absent_on, replace_if_on};
use crate::error::StoreError;

/// The record writes of one open transaction. It exists only inside the closure
/// of [`Database::transaction`], so a write through it can never outlive the
/// commit decision.
pub struct Transaction<'connection> {
    connection: &'connection Connection,
}

/// The two compare-and-swap writes every record module is built on, for a
/// [`Database`] (each write on its own) and for a [`Transaction`] (all or none).
pub(crate) trait RecordWriter {
    /// As [`Database::put_if_absent`].
    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError>;
    /// As [`Database::replace_if`].
    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError>;
}

impl RecordWriter for Database {
    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        Self::put_if_absent(self, name, value)
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        Self::replace_if(self, name, expected, value)
    }
}

impl RecordWriter for Transaction<'_> {
    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        put_if_absent_on(self.connection, name, value)
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        replace_if_on(self.connection, name, expected, value)
    }
}

impl Transaction<'_> {
    /// As [`Database::put_if_absent`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        <Self as RecordWriter>::put_if_absent(self, name, value)
    }

    /// As [`Database::replace_if`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        <Self as RecordWriter>::replace_if(self, name, expected, value)
    }
}

impl Database {
    /// Runs `work` in one write transaction: its writes are stored together if
    /// it returns `Ok` and none of them is stored if it returns an error (the
    /// error is returned as it is).
    ///
    /// `work` should do what it needs to know before it is called and only
    /// write inside, with compare-and-swap writes whose failure it turns into
    /// an error: that is what makes the others roll back.
    ///
    /// # Errors
    ///
    /// The error of `work`; [`StoreError::Sqlite`] if the transaction cannot be
    /// opened (for example a busy database past the timeout) or committed, in
    /// which case nothing was stored.
    pub fn transaction<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let open =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let value = work(&Transaction { connection: &open })?;
        open.commit()?;
        Ok(value)
    }
}
