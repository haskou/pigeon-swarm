// SPDX-License-Identifier: AGPL-3.0-only
//! `SQLite` adapter: one database file, one connection, two responsibilities.
//!
//! [`SqliteMailboxStore`] implements the [`MailboxStore`](super::MailboxStore)
//! port in `blobs` and the
//! [`MailboxRegistry`](crate::registry::MailboxRegistry) port in `registry`
//! (its tables and the step from the v0 schema are in `registry_schema`).
//! Both share the connection opened here, so a blob write and a registration
//! are serialized by the same lock and the same `SQLite` file.

mod blobs;
mod registry;
mod registry_schema;

use std::{path::Path, sync::Mutex};

use rusqlite::Connection;

use super::{StoreError, StoreLimits};

/// `SQLite` store (file in the node's data directory).
#[derive(Debug)]
pub struct SqliteMailboxStore {
    limits: StoreLimits,
    inner: Mutex<SqliteInner>,
}

/// State behind the lock: the connection and the blob byte total that the
/// quota check reads on every write (kept in memory, restored on open).
#[derive(Debug)]
struct SqliteInner {
    conn: Connection,
    total_bytes: u64,
}

impl SqliteMailboxStore {
    /// Opens (and creates, if needed) the database at `path`.
    ///
    /// Safe to open from a second process for inspection: the database is in
    /// WAL mode and writes are serialized by `SQLite`.
    ///
    /// # Errors
    /// [`StoreError`] when the file cannot be opened or initialized.
    pub fn open(path: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn, limits)
    }

    fn init(mut conn: Connection, limits: StoreLimits) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Before the first write (journal mode, tables): a database this node
        // does not know is refused as it is, not changed first.
        registry_schema::refuse_unknown_schema(&conn)?;
        // `journal_mode` returns a row, so it cannot go through `execute_batch`.
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        // Before the blob tables are created: the step from schema 0 or 2 drops
        // a `blobs` table that has no write proofs, and the new layout (with
        // its unique index on the digest) is created in its place. It also runs
        // before the byte total is read, which must not count those blobs.
        registry_schema::prepare(&mut conn)?;
        conn.execute_batch(blobs::SCHEMA)?;
        let total_bytes = blobs::stored_total_bytes(&conn)?;
        Ok(Self {
            limits,
            inner: Mutex::new(SqliteInner { conn, total_bytes }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        MailboxStore as _, PutOutcome,
        tests::{LIMITS, id, put},
    };

    /// A store on a fresh database in a temporary directory, which lives as
    /// long as the returned guard.
    pub(super) fn sqlite() -> (tempfile::TempDir, SqliteMailboxStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), LIMITS).unwrap();
        (dir, store)
    }

    #[test]
    fn sqlite_store_can_be_read_by_a_second_handle_while_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let writer = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        let reader = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(put(&writer, &id(1), b"hello"), PutOutcome::Stored);
        assert_eq!(
            reader.get(&id(1), 10, 1000).unwrap(),
            vec![b"hello".to_vec()]
        );
    }
}
