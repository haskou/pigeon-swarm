// SPDX-License-Identifier: AGPL-3.0-only
//! Several record writes that commit together or not at all (PS-482).
//!
//! [`Database::transaction`] opens one `SQLite` write transaction, hands the
//! caller a [`Transaction`] to write through, and commits only if the caller's
//! closure returns `Ok`. Any error, including a lost compare-and-swap, drops
//! the transaction and rolls back every write the closure made, so a caller can
//! store a contact and spend a prekey in one step: either both are stored or
//! neither is. The writes are the same two statements as the single-record
//! ones (`put_if_absent`, `replace_if`). A read through the [`Transaction`] sees
//! the writes made earlier in it; a caller that reads and then writes in one
//! step uses that one handle for both (a read on the [`Database`] would be a
//! different handle, and nothing would tie it to the transaction). The
//! compare-and-swap checks the value again at the write.
//!
//! The transaction is `IMMEDIATE`: it takes the write lock at once, so a second
//! handle or process waits for the driver's busy timeout instead of failing at
//! the first write after a long closure. No schema or record format changes.
//!
//! [`Transaction::delete_name_range`] removes a run of names in one statement,
//! for a record module that owns the meaning of its names (the session rows of
//! one device key, ADR 0011 section 2.6, merge list, point 6.5, PS-920). It is a range on
//! the primary key of `records`, never a scan, and it is private to this crate.

use rusqlite::{Connection, TransactionBehavior};
use zeroize::Zeroizing;

use super::{Database, authenticated, get_on, put_if_absent_on, put_on, replace_if_on};
use crate::error::StoreError;
use crate::sessions::refuse_reserved_name;

/// The statement of [`Transaction::delete_name_range`]. `name` is the primary key
/// of `records` with the default `BINARY` collation, so both bounds compare bytes
/// and the statement walks the index between them; a `LIKE` or a `substr` would
/// scan the table (PS-920).
const DELETE_NAME_RANGE: &str = "DELETE FROM records WHERE name >= ?1 AND name < ?2";

/// The record writes of one open transaction. It exists only inside the closure
/// of [`Database::transaction`], so a write through it can never outlive the
/// commit decision.
pub struct Transaction<'connection> {
    connection: &'connection Connection,
}

/// The read and the writes every record module is built on, for a [`Database`]
/// (each on its own) and for a [`Transaction`] (writes all or none, reads see
/// the transaction's own writes). A function that reads and writes takes one
/// `RecordWriter`, so both go through the same handle.
///
/// This is the one raw writer of the crate and it is crate-private: it checks no
/// name. The public writers of [`Database`] and [`Transaction`] refuse the
/// sessions namespace first (PS-952), so a row of that table is written only
/// through the sessions module, which owns its meaning.
pub(crate) trait RecordWriter {
    /// As [`Database::get`].
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    /// As [`Database::put`], without the check of the name.
    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError>;
    /// As [`Database::put_if_absent`], without the check of the name.
    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError>;
    /// As [`Database::replace_if`], without the check of the name.
    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError>;
}

impl RecordWriter for Database {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Self::get(self, name)
    }

    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        put_on(&self.connection, name, value)
    }

    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        put_if_absent_on(&self.connection, name, value)
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        replace_if_on(&self.connection, name, expected, value)
    }
}

impl RecordWriter for Transaction<'_> {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        get_on(self.connection, name)
    }

    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        put_on(self.connection, name, value)
    }

    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        put_if_absent_on(self.connection, name, value)
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        replace_if_on(self.connection, name, expected, value)
    }
}

impl Transaction<'_> {
    /// As [`Database::get`], inside the transaction: it sees the writes made
    /// earlier in it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        <Self as RecordWriter>::get(self, name)
    }

    /// As [`Database::put_if_absent`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table (nothing is written; a closure that returns the
    /// error rolls the whole transaction back), [`StoreError::Sqlite`].
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        refuse_reserved_name(name)?;
        <Self as RecordWriter>::put_if_absent(self, name, value)
    }

    /// As [`Database::replace_if`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) as for [`Transaction::put_if_absent`],
    /// [`StoreError::Sqlite`].
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        refuse_reserved_name(name)?;
        <Self as RecordWriter>::replace_if(self, name, expected, value)
    }
}

impl Transaction<'_> {
    /// Removes the record `name` inside the transaction (overwritten with
    /// zeros on disk by `secure_delete` once the transaction commits). Returns
    /// `true` when a record was there. The removal is stored with the other
    /// writes of the transaction or not at all (PS-500, so a caller can drop a
    /// superseded secret in the step that writes its successor).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub fn delete(&self, name: &str) -> Result<bool, StoreError> {
        let removed = self
            .connection
            .execute("DELETE FROM records WHERE name = ?1", [name])
            .map(|rows| rows == 1)
            .map_err(StoreError::from);
        authenticated(self.connection, removed)
    }

    /// As [`Transaction::delete`], but only while the record `required` is
    /// stored too: one statement checks it, so a superseded secret goes only
    /// together with a successor that is in the database (or in this very
    /// transaction, whose writes the statement sees).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub fn delete_if_present(&self, name: &str, required: &str) -> Result<bool, StoreError> {
        let removed = self
            .connection
            .execute(
                "DELETE FROM records WHERE name = ?1 AND EXISTS (SELECT 1 FROM records WHERE name = ?2)",
                [name, required],
            )
            .map(|rows| rows == 1)
            .map_err(StoreError::from);
        authenticated(self.connection, removed)
    }

    /// Removes every record whose name is at or above `first` and below `end`,
    /// in byte order, inside the transaction (overwritten as in
    /// [`Transaction::delete`]); returns how many were there.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`].
    pub(crate) fn delete_name_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        let removed = self
            .connection
            .execute(DELETE_NAME_RANGE, [first, end])
            .map_err(StoreError::from);
        authenticated(self.connection, removed)
    }
}

impl Database {
    /// Runs `work` in one write transaction: its writes are stored together if
    /// it returns `Ok` and none of them is stored if it returns an error (the
    /// error is returned as it is, whatever its type: a caller with an error
    /// type of its own needs no sentinel to force the rollback).
    ///
    /// `work` should do what it needs to know before it is called and only
    /// write inside, with compare-and-swap writes whose failure it turns into
    /// an error: that is what makes the others roll back.
    ///
    /// # Errors
    ///
    /// The error of `work`; [`StoreError::Sqlite`], converted through
    /// `E: From<StoreError>`, if the transaction cannot be opened (for example
    /// a busy database past the timeout) or committed, in which case nothing
    /// was stored; [`StoreError::PageAuthentication`] (as `E`) when a page
    /// failed its authentication during the transaction, whatever `work`
    /// returned.
    pub fn transaction<T, E: From<StoreError>>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let begun =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
                .map_err(StoreError::from);
        let open = authenticated(&self.connection, begun)?;
        match work(&Transaction { connection: &open }) {
            Ok(value) => {
                // Before the commit, so a page that failed inside `work` is
                // rolled back with the transaction (the early return drops it);
                // after it, because the commit reads pages too.
                authenticated(&self.connection, Ok(()))?;
                let committed = open.commit().map_err(StoreError::from);
                authenticated(&self.connection, committed)?;
                Ok(value)
            }
            Err(error) => {
                // The rollback result is not the caller's: `error` is.
                let _rolled_back = open.rollback();
                authenticated(&self.connection, Ok(()))?;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::super::{SCHEMA, open_memory_connection};
    use super::*;
    use crate::test_fixture::real_keys;

    /// The table of a profile, on a connection with no key: these two tests look
    /// at the statement, and no key or record value takes part in them. The rows
    /// of a real profile are in the `sessions_table` tests.
    fn records_table() -> Connection {
        let connection = open_memory_connection().expect("in-memory");
        connection.execute_batch(SCHEMA).expect("schema");
        connection
    }

    /// A profile database with a real key of the chain (Argon2id at the test
    /// cost, then `create_database_key`), in `directory`.
    fn keyed_database(directory: &std::path::Path) -> Database {
        let (_, database_key, _) = real_keys("transaction unit test password");
        Database::create(&directory.join("profile.db"), &database_key).expect("create database")
    }

    fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
        database
            .get(name)
            .expect("read")
            .map(|value| value.to_vec())
    }

    fn names(connection: &Connection) -> Vec<String> {
        let mut statement = connection
            .prepare("SELECT name FROM records ORDER BY name")
            .expect("prepare");
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    }

    #[test]
    fn the_range_delete_walks_the_primary_key_between_both_bounds() {
        let connection = records_table();
        let plan: String = connection
            .query_row(
                &format!("EXPLAIN QUERY PLAN {DELETE_NAME_RANGE}"),
                ["a", "b"],
                |row| row.get(3),
            )
            .expect("plan");
        assert!(
            plan.contains("SEARCH records USING PRIMARY KEY (name>? AND name<?)"),
            "{plan}"
        );
    }

    #[test]
    fn the_range_holds_its_first_name_and_not_its_end() {
        // A keyed database: every statement of the store reads the status of
        // the authentication of the pages, which a connection with no key lacks.
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());
        let connection = &database.connection;
        for name in ["a-", "a.", "a.1", "a.9", "a/", "a/1"] {
            connection
                .execute(
                    "INSERT INTO records (name, value) VALUES (?1, ?2)",
                    params![name, b"value".as_slice()],
                )
                .expect("insert");
        }
        let removed = Transaction { connection }
            .delete_name_range("a.", "a/")
            .expect("delete");
        assert_eq!(removed, 3);
        assert_eq!(names(connection), ["a-", "a/", "a/1"]);
    }

    /// The `RecordWriter` put of a transaction is stored when the transaction
    /// commits.
    #[test]
    fn a_put_through_a_transaction_is_visible_after_commit() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());

        database
            .transaction(|transaction| RecordWriter::put(transaction, "committed", b"kept"))
            .expect("commits");

        assert_eq!(stored(&database, "committed"), Some(b"kept".to_vec()));
    }

    /// The `RecordWriter` put of a transaction is seen inside it and is gone
    /// once the transaction rolls back on the closure's error.
    #[test]
    fn a_put_through_a_transaction_is_absent_after_rollback() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());

        let rolled_back: Result<(), StoreError> = database.transaction(|transaction| {
            RecordWriter::put(transaction, "rolled back", b"dropped")?;
            let inside = RecordWriter::get(transaction, "rolled back")?.map(|value| value.to_vec());
            assert_eq!(inside, Some(b"dropped".to_vec()), "seen inside");
            Err(StoreError::DatabaseFile)
        });

        assert_eq!(rolled_back, Err(StoreError::DatabaseFile));
        assert_eq!(stored(&database, "rolled back"), None);
    }
}
