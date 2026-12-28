// SPDX-License-Identifier: AGPL-3.0-only
//! The one way to open the database of the directory records: every record store opens
//! the file through [`RecordDatabase::open`], which creates every table and guard
//! trigger in one fixed order, so the file never depends on which store opened first.
//!
//! **Deletion is a helper's job.** Every connection runs `PRAGMA recursive_triggers =
//! ON`, so a `REPLACE` fires the same `DELETE` triggers as a plain `DELETE`; the
//! guards, the helper flag and the lock are in [`super::delete_guard`].
//!
//! **Two connections, so reads do not queue behind writes.** SQLite lets one writer at
//! a time in; a write that waits for the lock (up to [`BUSY_TIMEOUT`]) holds the mutex
//! of its connection. A fetch does not need that lock (WAL readers never wait), so reads
//! go through their own read-only connection and mutex.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior};

use super::RecordStoreError;
use super::connection_lock;
use super::delete_guard;
use super::device_list;
use super::versioned::RecordTable;
use crate::store::lock;

/// How long a write waits for another handle's write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Tables of the records whose rows may only exist for an account that has an
/// `IdentityDoc`: a record written for a removed account would give a re-created
/// account an old floor (and, for the `DeviceList`, an old join). The bundle and
/// prekey tables are guarded the same way by `bundle::create_tables`.
const GUARDED_TABLES: [&str; 2] = ["device_lists", "profiles"];

/// The message of the abort that the guard triggers raise. The trigger cannot
/// carry a code of its own, so [`RecordStoreError::is_missing_identity_doc`]
/// recognizes it by this text together with the constraint-violation code.
pub(super) const MISSING_IDENTITY_DOC_MESSAGE: &str = "the account has no identity doc";

/// The database of the directory records: a connection for writes and one for
/// reads, each behind its own mutex. The writer is taken last and released
/// first, and never held while a signature is checked ([`super::write_path`]).
pub(super) struct RecordDatabase {
    writer: Mutex<Connection>,
    reader: Mutex<Connection>,
}

impl RecordDatabase {
    /// Opens (and creates, if needed) the database at `path`: WAL mode with
    /// `synchronous = FULL` (a floor lost to a power cut is a rollback hole,
    /// ADR 0014 section 2.10), recursive triggers on both connections (a
    /// `REPLACE` must fire the delete guards), every table of the records, a
    /// trigger on each table that refuses a row for an account without an
    /// `IdentityDoc`, and delete and key-change guards on every table
    /// ([`delete_guard`]). The connections are locked after that: they refuse a
    /// schema change, an `ATTACH` and a `PRAGMA` that sets a value.
    ///
    /// The trigger closes the race that the order of the key lookup (before the
    /// lock, [`AccountKeyLookup`](super::device_list::AccountKeyLookup)) leaves
    /// open: a record that was verified just before its account was removed must
    /// not be stored after it. The stores also re-check the account inside their
    /// transaction; the trigger is the last line, and its abort is answered as
    /// `UNKNOWN_ACCOUNT` ([`RecordStoreError::is_missing_identity_doc`]).
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub(super) fn open(path: &Path) -> Result<Self, RecordStoreError> {
        let mut writer = connect(path)?;
        // `journal_mode` returns a row, so it cannot go through `execute_batch`.
        writer.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        writer.execute_batch("PRAGMA synchronous = FULL;")?;
        // One transaction, so two stores that open a new file together cannot
        // interleave their statements: the order below is the order in the file.
        let transaction = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
        create_schema(&transaction)?;
        transaction.commit()?;
        connection_lock::lock_writer(&mut writer)?;
        Ok(Self {
            writer: Mutex::new(writer),
            reader: Mutex::new(open_reader(path)?),
        })
    }

    /// The connection for writes. Hold it for the transaction only.
    #[cfg(not(test))]
    pub(super) fn writer(&self) -> MutexGuard<'_, Connection> {
        lock(&self.writer)
    }

    /// The connection for writes. Hold it for the transaction only. The test
    /// build tells `probe::writer_held` once the mutex is held; the product
    /// build above has no such call.
    #[cfg(test)]
    pub(super) fn writer(&self) -> MutexGuard<'_, Connection> {
        let connection = lock(&self.writer);
        super::probe::writer_held();
        connection
    }

    /// The read-only connection, for fetches and for reads that need no lock.
    pub(super) fn reader(&self) -> MutexGuard<'_, Connection> {
        lock(&self.reader)
    }
}

impl std::fmt::Debug for RecordDatabase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecordDatabase")
            .finish_non_exhaustive()
    }
}

/// A read-only connection to the database at `path`, which is there with its tables.
///
/// # Errors
/// [`RecordStoreError::Database`] when the file cannot be opened.
fn open_reader(path: &Path) -> Result<Connection, RecordStoreError> {
    locked_reader(connect(path)?)
}

/// As [`open_reader`], and the connection keeps no page in memory between two reads: one
/// that reads little every second does not add a page cache to the memory of the node.
///
/// # Errors
/// [`RecordStoreError::Database`] when the file cannot be opened.
pub(super) fn open_reader_without_cache(path: &Path) -> Result<Connection, RecordStoreError> {
    let reader = connect(path)?;
    reader.execute_batch("PRAGMA cache_size = 0;")?;
    locked_reader(reader)
}

fn locked_reader(mut reader: Connection) -> Result<Connection, RecordStoreError> {
    reader.execute_batch("PRAGMA query_only = ON;")?;
    connection_lock::lock_reader(&mut reader)?;
    Ok(reader)
}

fn connect(path: &Path) -> Result<Connection, RecordStoreError> {
    let connection = Connection::open(path)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    // The delete guards of the protected tables must see the rows that a
    // `REPLACE` or an `INSERT OR REPLACE` removes as part of the statement:
    // SQLite fires `DELETE` triggers for those only when recursive triggers are
    // on. Every connection that can write gets the pragma here, the one place
    // both the writer and the reader are opened.
    connection.execute_batch("PRAGMA recursive_triggers = ON;")?;
    Ok(connection)
}

/// Makes the database at `path` with the empty tables of the records.
///
/// # Errors
/// [`RecordStoreError::Database`] when the file cannot be made.
pub(crate) fn make_database(path: &Path) -> Result<(), RecordStoreError> {
    RecordDatabase::open(path).map(drop)
}

/// The empty tables of the records, in memory: what a file is compared with.
///
/// # Errors
/// [`RecordStoreError::Database`] when `SQLite` cannot make them.
pub(crate) fn empty_tables() -> Result<Connection, RecordStoreError> {
    let connection = Connection::open_in_memory()?;
    create_schema(&connection)?;
    Ok(connection)
}

/// Every table and trigger, in the one order of the file: the `IdentityDoc` that
/// the others are guarded by, the handle records, the count of identities
/// admitted through this node, the `Profile`, the `DeviceList` with the triggers of both, the
/// bundle and prekey tables with their own, the changes of the members, then the delete
/// flag and the guards of every table.
fn create_schema(connection: &Connection) -> Result<(), RecordStoreError> {
    RecordTable::IdentityDoc.create(connection)?;
    super::handle_entry::create_table(connection)?;
    super::identity_doc::create_admitted_table(connection)?;
    RecordTable::Profile.create(connection)?;
    device_list::create_table(connection)?;
    for table in GUARDED_TABLES {
        guard_table(connection, table)?;
    }
    super::bundle::create_tables(connection)?;
    super::member_changes::create_table(connection)?;
    delete_guard::create_flag_table(connection)?;
    delete_guard::install_guards(connection)
}

/// Makes `table` refuse a row for an account without an `IdentityDoc`. `table`
/// is a fixed identifier of this crate, never input, and has an `account_id`
/// column. The trigger reads `identity_docs` only when it fires.
pub(super) fn guard_table(connection: &Connection, table: &str) -> Result<(), RecordStoreError> {
    connection.execute_batch(&format!(
        "CREATE TRIGGER IF NOT EXISTS {table}_need_an_identity_doc
         BEFORE INSERT ON {table}
         WHEN NOT EXISTS (SELECT 1 FROM identity_docs WHERE account_id = NEW.account_id)
         BEGIN SELECT RAISE(ABORT, '{MISSING_IDENTITY_DOC_MESSAGE}'); END;"
    ))?;
    Ok(())
}
