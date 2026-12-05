// SPDX-License-Identifier: AGPL-3.0-only
//! Several record writes that commit together or not at all.
//!
//! [`Database::transaction`] opens one backend write transaction, hands the caller a
//! [`Transaction`] and commits only if the closure returns `Ok`; any error, including a lost
//! compare-and-swap, rolls back every write, so a contact is stored and a prekey spent in one
//! step or not at all. The writes are the row changes of the single-record ones (`put_if_absent`,
//! `replace_if`); each checks the tag of the row it reads and carries its change into the head
//! row of the record set (ADR 0002 section 2.12). A read through the [`Transaction`] sees the
//! earlier writes, so a read-then-write step uses that one handle for both.
//! The transaction takes the write lock at once (`begin` of the backend), so no other writer comes
//! between a read and a write of it; a closure that panics is rolled back as it unwinds.
//! [`Transaction::delete_name_range`]
//! removes a run of names in one statement for a record module that owns the meaning of its names
//! (ADR 0011 section 2.6, merge list, point 6.5); it is a range on the primary key, never a scan,
//! and private to this crate. Notes: ADR 0002 section 2.12.1, `transaction.rs`.

use zeroize::Zeroizing;

use super::backend::RecordBackend;
use super::rows::{NamedRows, Rows};
use super::{Database, refuse_reserved_deleter_name, refuse_reserved_writer_name};
use crate::error::StoreError;

/// The record writes of one open transaction. It exists only inside the closure
/// of [`Database::transaction`], so a write through it can never outlive the
/// commit decision.
pub struct Transaction<'database> {
    pub(super) rows: Rows<'database>,
}

/// The read and the writes every record module is built on, for a [`Database`]
/// (each on its own) and for a [`Transaction`] (writes all or none, reads see
/// the transaction's own writes). A function that reads and writes takes one
/// `RawRecords`, so both go through the same handle.
///
/// This is the one raw writer of the crate and it is crate-private: it checks no
/// name. The public writers of [`Database`] and [`Transaction`] refuse the
/// sessions namespace first (ADR 0011 section 2.6), so a row of that table is written only
/// through the sessions module, which owns its meaning.
pub(crate) trait RawRecords {
    /// As [`Database::get`].
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    /// As [`Database::put`], without the check of the name.
    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError>;
    /// As [`Database::put_if_absent`], without the check of the name.
    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError>;
    /// As [`Database::replace_if`], without the check of the name.
    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError>;
    /// As [`Transaction::delete`], without the check of the name.
    fn delete(&self, name: &str) -> Result<bool, StoreError>;
    /// The rows with `first <= name < end`, in byte order, as name and value,
    /// each after its tag verified; the caller bounds the width of the range.
    fn read_name_range(&self, first: &str, end: &str) -> Result<NamedRows, StoreError>;
    /// The names that start with `prefix`, in byte order, with no tag
    /// checked; the caller bounds the count.
    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
    /// The sum of the stored value lengths of the rows with
    /// `first <= name < end`, read by the backend, never tallied in memory.
    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError>;
}

impl RawRecords for Database {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Self::get(self, name)
    }

    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.transaction(|transaction| transaction.rows.put(name, value))
    }

    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        self.transaction(|transaction| transaction.rows.put_if_absent(name, value))
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        self.transaction(|transaction| transaction.rows.replace_if(name, expected, value))
    }

    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        self.transaction(|transaction| transaction.rows.delete(name))
    }

    fn read_name_range(&self, first: &str, end: &str) -> Result<NamedRows, StoreError> {
        self.rows().read_name_range(first, end)
    }

    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.rows().names_with_prefix(prefix)
    }

    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.rows().sum_value_lengths(first, end)
    }
}

impl RawRecords for Transaction<'_> {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.rows.get(name)
    }

    fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.rows.put(name, value)
    }

    fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        self.rows.put_if_absent(name, value)
    }

    fn replace_if(&self, name: &str, expected: &[u8], value: &[u8]) -> Result<bool, StoreError> {
        self.rows.replace_if(name, expected, value)
    }

    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        self.rows.delete(name)
    }

    fn read_name_range(&self, first: &str, end: &str) -> Result<NamedRows, StoreError> {
        self.rows.read_name_range(first, end)
    }

    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.rows.names_with_prefix(prefix)
    }

    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.rows.sum_value_lengths(first, end)
    }
}

impl Transaction<'_> {
    /// As [`Database::get`], inside the transaction: it sees the writes made
    /// earlier in it.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag.
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        <Self as RawRecords>::get(self, name)
    }

    /// As [`Database::put_if_absent`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table, or [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// in the namespace of the chat history,
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (nothing is written; a closure that returns the
    /// error rolls the whole transaction back), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row already there does not match its tag.
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
        <Self as RawRecords>::put_if_absent(self, name, value)
    }

    /// As [`Database::replace_if`], inside the transaction.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) as for [`Transaction::put_if_absent`],
    /// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the stored row does not
    /// match its tag.
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
        <Self as RawRecords>::replace_if(self, name, expected, value)
    }
}

impl Transaction<'_> {
    /// Removes the record `name` inside the transaction (overwritten with
    /// zeros on disk by `secure_delete` once the transaction commits). Returns
    /// `true` when a record was there. The removal is stored with the other
    /// writes of the transaction or not at all (so a caller can drop a
    /// superseded secret in the step that writes its successor).
    ///
    /// # Errors
    ///
    /// [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// when `name` is in the namespace of the chat history (its rows go only
    /// together, with the conversation),
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (its rows end only by the table of the
    /// outbox), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag (nothing is removed).
    pub fn delete(&self, name: &str) -> Result<bool, StoreError> {
        refuse_reserved_deleter_name(name)?;
        <Self as RawRecords>::delete(self, name)
    }

    /// As [`Transaction::delete`], but only while the record `required` is
    /// stored too: the transaction reads it first, so a superseded secret goes
    /// only together with a successor that is in the database (or in this very
    /// transaction, whose writes the read sees).
    ///
    /// # Errors
    ///
    /// [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// and [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// as for [`Transaction::delete`], [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row `name` or the row
    /// `required` does not match its tag (nothing is removed).
    pub fn delete_if_present(&self, name: &str, required: &str) -> Result<bool, StoreError> {
        refuse_reserved_deleter_name(name)?;
        self.rows.delete_if_present(name, required)
    }

    /// Removes every record whose name is at or above `first` and below `end`,
    /// in byte order, inside the transaction (overwritten as in
    /// [`Transaction::delete`]); returns how many were there.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when one of the rows does not
    /// match its tag (nothing is removed).
    pub(crate) fn delete_name_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.rows.delete_name_range(first, end)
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
    /// The error of `work`; [`StoreError::BackendFault`], converted through
    /// `E: From<StoreError>`, if the transaction cannot be opened (for example
    /// a busy database past the timeout) or committed, in which case nothing
    /// was stored; [`StoreError::ContainerAuthentication`] (as `E`) when a page
    /// failed its authentication during the transaction, whatever `work`
    /// returned. The row changes `work` makes return
    /// [`StoreError::RecordAuthentication`] for a row that does not match its
    /// tag and [`StoreError::RecordSetAuthentication`] for a missing or
    /// malformed head row, through `work`.
    pub fn transaction<T, E: From<StoreError>>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        // The guard exists before `begin`: a `begin` that opened the backend
        // transaction and then failed (a container that failed its
        // authentication) is rolled back as the guard drops, so it never keeps
        // the write lock. A rollback outside a transaction does nothing.
        let mut open = OpenTransaction {
            backend: self.backend.as_ref(),
            ended: false,
        };
        self.backend.begin()?;
        let transaction = Transaction { rows: self.rows() };
        match work(&transaction) {
            Ok(value) => {
                open.commit()?;
                Ok(value)
            }
            Err(error) => {
                open.rollback()?;
                Err(error)
            }
        }
    }
}

/// The backend transaction of one [`Database::transaction`] call, from just
/// before its `begin` to its end. Dropped before it ended (the `begin` failed,
/// the closure panicked, the commit or the rollback failed), it rolls the
/// transaction back, so no write of it stays and the write lock is released.
struct OpenTransaction<'database> {
    backend: &'database dyn RecordBackend,
    ended: bool,
}

impl OpenTransaction<'_> {
    /// Commits; a commit that fails is rolled back when `self` drops.
    fn commit(&mut self) -> Result<(), StoreError> {
        self.backend.commit()?;
        self.ended = true;
        Ok(())
    }

    /// Rolls back for a closure that returned an error. The rollback result is
    /// not the caller's, the closure's error is; a container that failed its
    /// authentication on the way is reported instead. A rollback that failed
    /// is tried again when `self` drops.
    fn rollback(&mut self) -> Result<(), StoreError> {
        match self.backend.rollback() {
            Ok(()) => {
                self.ended = true;
                Ok(())
            }
            Err(StoreError::ContainerAuthentication) => Err(StoreError::ContainerAuthentication),
            Err(_) => Ok(()),
        }
    }
}

impl Drop for OpenTransaction<'_> {
    fn drop(&mut self) {
        if !self.ended {
            // Nothing to report from a drop: the transaction is gone either way.
            let _rolled_back = self.backend.rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::super::profile_format;
    use super::super::sqlcipher::{DELETE_NAME_RANGE, SCHEMA, open_memory_connection};
    use super::*;
    use crate::test_fixture::real_keys;

    /// The tables of a profile, on a connection with no key: this test looks at
    /// the statement, and no key or record value takes part in it. The rows of
    /// a real profile are in the `sessions_table` tests.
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
        for name in ["a-", "a.", "a.1", "a.9", "a/", "a/1"] {
            database.put(name, b"value").expect("put");
        }
        let removed = database
            .transaction(|transaction| transaction.delete_name_range("a.", "a/"))
            .expect("delete");
        assert_eq!(removed, 3);
        assert_eq!(
            names(database.connection()),
            ["a-", "a/", "a/1", profile_format::RECORD_NAME]
        );
    }

    /// The `RawRecords` put of a transaction is stored when the transaction
    /// commits.
    #[test]
    fn a_put_through_a_transaction_is_visible_after_commit() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());

        database
            .transaction(|transaction| RawRecords::put(transaction, "committed", b"kept"))
            .expect("commits");

        assert_eq!(stored(&database, "committed"), Some(b"kept".to_vec()));
    }

    /// The `RawRecords` compare-and-swap of a database replaces the value
    /// and returns `true` only while the value is still the expected one; on
    /// another value it returns `false` and leaves the row as it is.
    #[test]
    fn the_record_writer_of_a_database_replaces_only_the_expected_value() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());
        database.put("record", b"first").expect("put");

        let replaced = RawRecords::replace_if(&database, "record", b"other", b"second");
        assert_eq!(replaced, Ok(false), "another expected value");
        assert_eq!(stored(&database, "record"), Some(b"first".to_vec()));

        let replaced = RawRecords::replace_if(&database, "record", b"first", b"second");
        assert_eq!(replaced, Ok(true), "the expected value");
        assert_eq!(stored(&database, "record"), Some(b"second".to_vec()));
    }

    /// The `RawRecords` put of a transaction is seen inside it and is gone
    /// once the transaction rolls back on the closure's error.
    #[test]
    fn a_put_through_a_transaction_is_absent_after_rollback() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());

        let rolled_back: Result<(), StoreError> = database.transaction(|transaction| {
            RawRecords::put(transaction, "rolled back", b"dropped")?;
            let inside = RawRecords::get(transaction, "rolled back")?.map(|value| value.to_vec());
            assert_eq!(inside, Some(b"dropped".to_vec()), "seen inside");
            Err(StoreError::StorageMissingOrPresent)
        });

        assert_eq!(rolled_back, Err(StoreError::StorageMissingOrPresent));
        assert_eq!(stored(&database, "rolled back"), None);
    }

    /// A closure that panics leaves no write behind and no transaction open:
    /// its put is gone, and the next transaction of the same handle begins
    /// and commits.
    #[test]
    fn a_panicking_closure_leaves_nothing_committed_and_the_next_transaction_begins() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), StoreError> = database.transaction(|transaction| {
                RawRecords::put(transaction, "panicked", b"dropped")?;
                panic!("the closure panics after its write");
            });
        }));

        assert!(unwound.is_err(), "the closure panicked");
        assert_eq!(stored(&database, "panicked"), None);
        database
            .transaction(|transaction| RawRecords::put(transaction, "next", b"kept"))
            .expect("the next transaction begins and commits");
        assert_eq!(stored(&database, "next"), Some(b"kept".to_vec()));
    }

    /// A container that fails its authentication inside the transaction is
    /// reported in place of the closure's own error, and nothing of the
    /// transaction stays; a closure error with no such failure is returned as
    /// it is.
    #[test]
    fn a_container_that_fails_inside_a_failed_transaction_is_reported_over_its_error() {
        use super::super::conformance::{MemoryStore, Planting as _};

        let (_, key, _) = real_keys("transaction container unit test password");
        let store = MemoryStore::new();
        let backend = store.handle(super::super::Tables::Create).expect("handle");
        let database =
            Database::with_backend(backend, &key, super::super::Tables::Create).expect("create");
        let own_error: Result<(), StoreError> = database.transaction(|transaction| {
            RawRecords::put(transaction, "plain", b"dropped")?;
            Err(StoreError::RecordSetAuthentication)
        });
        assert_eq!(own_error, Err(StoreError::RecordSetAuthentication));
        assert_eq!(stored(&database, "plain"), None);

        let failed: Result<(), StoreError> = database.transaction(|transaction| {
            RawRecords::put(transaction, "failed", b"dropped")?;
            store.fail_container();
            Err(StoreError::RecordSetAuthentication)
        });
        assert_eq!(failed, Err(StoreError::ContainerAuthentication));
    }
}
