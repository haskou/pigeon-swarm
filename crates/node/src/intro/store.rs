// SPDX-License-Identifier: AGPL-3.0-only
//! The intro blobs on disk (ADR 0021 section 2.7): one `SQLite` table of
//! ciphertext, in a database file of its own so that the intro budget and the
//! mailbox quota never draw on each other.
//!
//! A row holds the queue key, the slice of the budget (stranger or linking),
//! the time the node stored the blob and the blob. **It holds no source
//! prefix**: the link from a prefix to its blobs is kept in memory only (see
//! [`super::ledger`]).
//!
//! **Storage policy** (the one of `crates/store`, spec section 3.3, so a deleted
//! or expired first message does not stay readable on the disk; SL-PS499-r2
//! follow-up):
//!
//! | Pragma | Value | Why |
//! |---|---|---|
//! | `secure_delete` | `ON` | deleted rows are overwritten with zeros, so a blob is not left in a free page |
//! | `journal_mode` | `DELETE` | rollback journal removed at commit; no WAL, whose old frames keep superseded pages (with the blob) until a checkpoint and whose file is not truncated |
//! | `synchronous` | `FULL` | the journal mode above is only durable with it |
//! | `temp_store` | `MEMORY` | temporary tables and indices never reach a temporary file |
//!
//! The store is one connection behind the service's lock, so the WAL gave no
//! concurrency and only cost the guarantee. Every value, the four above, is read back
//! on open: a policy that did not take hold fails the open. The file is not `SQLCipher`; it
//! holds ciphertext sealed by the senders.

use std::{path::Path, time::Duration};

use pigeon_proto::mailbox_v1::IntroQueueKey;
use rusqlite::{Connection, params};

use super::ledger::QueueKind;

/// What `PRAGMA secure_delete` reports for `ON`.
const SECURE_DELETE_ON: i64 = 1;
/// What `PRAGMA synchronous` reports for `FULL`.
const SYNCHRONOUS_FULL: i64 = 2;
/// What `PRAGMA temp_store` reports for `MEMORY`.
const TEMP_STORE_MEMORY: i64 = 2;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS intro_blobs (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        queue_key BLOB    NOT NULL,
        linking   INTEGER NOT NULL,
        stored_at INTEGER NOT NULL,
        blob      BLOB    NOT NULL
    );
    CREATE INDEX IF NOT EXISTS intro_blobs_by_queue ON intro_blobs (queue_key, id);
    CREATE INDEX IF NOT EXISTS intro_blobs_by_time ON intro_blobs (stored_at);
";

/// Sets the pragmas of the module documentation on `connection`.
pub(super) fn apply_policy(connection: &Connection) -> Result<(), IntroStoreError> {
    // `journal_mode` returns a row, so it cannot go through `execute_batch`.
    connection.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    connection.execute_batch(
        "PRAGMA secure_delete = ON; PRAGMA synchronous = FULL; PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

/// Reads every pragma of the module documentation back. A policy that did not
/// take hold is an error: the open fails instead of leaving first messages in
/// free pages, a journal or a temporary file.
pub(super) fn verify_policy(connection: &Connection) -> Result<(), IntroStoreError> {
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let read_back = |pragma: &str| -> Result<i64, IntroStoreError> {
        Ok(connection.query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))?)
    };
    // An in-memory database has no journal file and reports `memory`.
    let journal_is_safe = matches!(journal_mode.as_str(), "delete" | "memory");
    let policy_holds = journal_is_safe
        && read_back("secure_delete")? == SECURE_DELETE_ON
        && read_back("synchronous")? == SYNCHRONOUS_FULL
        && read_back("temp_store")? == TEMP_STORE_MEMORY;
    if policy_holds {
        Ok(())
    } else {
        Err(IntroStoreError(
            "the storage policy of the intro store did not take hold".to_owned(),
        ))
    }
}

/// The identifier of a stored intro blob, unique for the life of the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntroBlobId(i64);

impl IntroBlobId {
    /// The number the identifier is built from, for a confirm that names blobs.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// An identifier from its number.
    #[must_use]
    pub const fn new(number: i64) -> Self {
        Self(number)
    }
}

/// A blob that left the store, with what the ledger needs to give its bytes
/// back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removed {
    /// The blob.
    pub id: IntroBlobId,
    /// The queue it was in.
    pub queue: IntroQueueKey,
    /// The slice of the budget it drew on.
    pub kind: QueueKind,
    /// Its size in bytes.
    pub size: u64,
}

/// A stored blob as a read returns it.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredIntroBlob {
    /// The identifier a confirm names.
    pub id: IntroBlobId,
    /// The ciphertext, as it was written.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for StoredIntroBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredIntroBlob")
            .field("id", &self.id)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// A storage failure. Never carries blob contents.
#[derive(Debug, thiserror::Error)]
#[error("intro store failure: {0}")]
pub struct IntroStoreError(String);

impl From<rusqlite::Error> for IntroStoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self(error.to_string())
    }
}

/// The intro blobs. Not synchronized: the service holds it behind its lock.
pub struct IntroStore {
    connection: Connection,
}

impl IntroStore {
    /// Opens (and creates, if needed) the database at `path`.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the file cannot be opened or initialized.
    pub fn open(path: &Path) -> Result<Self, IntroStoreError> {
        Self::init(Connection::open(path)?)
    }

    /// An empty store in memory, for tests.
    ///
    /// # Errors
    /// [`IntroStoreError`] when `SQLite` cannot create it.
    pub fn open_in_memory() -> Result<Self, IntroStoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Applies the storage policy of the module documentation, checks that it
    /// took hold and creates the table.
    fn init(connection: Connection) -> Result<Self, IntroStoreError> {
        connection.busy_timeout(Duration::from_secs(5))?;
        apply_policy(&connection)?;
        verify_policy(&connection)?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    /// Stores a blob at `stored_at` (seconds since the Unix epoch).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the write fails.
    pub fn insert(
        &self,
        queue: &IntroQueueKey,
        kind: QueueKind,
        stored_at: i64,
        blob: &[u8],
    ) -> Result<IntroBlobId, IntroStoreError> {
        self.connection.execute(
            "INSERT INTO intro_blobs (queue_key, linking, stored_at, blob) VALUES (?1, ?2, ?3, ?4)",
            params![
                queue.as_bytes().as_slice(),
                i64::from(kind == QueueKind::Linking),
                stored_at,
                blob
            ],
        )?;
        Ok(IntroBlobId(self.connection.last_insert_rowid()))
    }

    /// Deletes every row of a linking queue, wherever it belongs, and returns
    /// how many went. The caller (`IntroService::new`) runs this before
    /// restoring the ledger: a linking row's binding to its temporary device
    /// key lives in memory only and does not survive a restart, so the row
    /// must not either (ADR 0021 section 2.7; security-lead review, finding 1).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn delete_all_linking(&self) -> Result<usize, IntroStoreError> {
        Ok(self
            .connection
            .execute("DELETE FROM intro_blobs WHERE linking = 1", [])?)
    }

    /// Every stored blob's queue, slice and size, to restore the ledger.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the read fails.
    pub fn usage(&self) -> Result<Vec<Removed>, IntroStoreError> {
        self.removed_rows(
            "SELECT id, queue_key, linking, length(blob) FROM intro_blobs",
            [],
        )
    }

    /// The blobs of `queue` stored at or after `not_before`, oldest first, at
    /// most `max_blobs` and `max_bytes` in total. Deletes nothing.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the read fails.
    pub fn read(
        &self,
        queue: &IntroQueueKey,
        not_before: i64,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<StoredIntroBlob>, IntroStoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, blob FROM intro_blobs WHERE queue_key = ?1 AND stored_at >= ?2 ORDER BY id",
        )?;
        let mut rows = statement.query(params![queue.as_bytes().as_slice(), not_before])?;
        let mut blobs = Vec::new();
        let mut bytes = 0_usize;
        while let Some(row) = rows.next()? {
            let blob: Vec<u8> = row.get(1)?;
            if blobs.len() == max_blobs || bytes.saturating_add(blob.len()) > max_bytes {
                break;
            }
            bytes += blob.len();
            blobs.push(StoredIntroBlob {
                id: IntroBlobId(row.get(0)?),
                bytes: blob,
            });
        }
        Ok(blobs)
    }

    /// Deletes the blobs stored before `not_before` and returns them.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn delete_older_than(&self, not_before: i64) -> Result<Vec<Removed>, IntroStoreError> {
        let removed = self.removed_rows(
            "SELECT id, queue_key, linking, length(blob) FROM intro_blobs WHERE stored_at < ?1",
            [not_before],
        )?;
        self.connection
            .execute("DELETE FROM intro_blobs WHERE stored_at < ?1", [not_before])?;
        Ok(removed)
    }

    /// Deletes the blobs of `queue` that are in `ids` and returns them. An id
    /// of another queue is left alone.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn delete_blobs(
        &self,
        queue: &IntroQueueKey,
        ids: &[IntroBlobId],
    ) -> Result<Vec<Removed>, IntroStoreError> {
        let mut removed = Vec::new();
        for id in ids {
            let rows = self.removed_rows(
                "SELECT id, queue_key, linking, length(blob) FROM intro_blobs \
                 WHERE id = ?1 AND queue_key = ?2",
                params![id.0, queue.as_bytes().as_slice()],
            )?;
            self.connection.execute(
                "DELETE FROM intro_blobs WHERE id = ?1 AND queue_key = ?2",
                params![id.0, queue.as_bytes().as_slice()],
            )?;
            removed.extend(rows);
        }
        Ok(removed)
    }

    /// Deletes every blob of `queue` and returns them.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn delete_queue(&self, queue: &IntroQueueKey) -> Result<Vec<Removed>, IntroStoreError> {
        let removed = self.removed_rows(
            "SELECT id, queue_key, linking, length(blob) FROM intro_blobs WHERE queue_key = ?1",
            [queue.as_bytes().as_slice()],
        )?;
        self.connection.execute(
            "DELETE FROM intro_blobs WHERE queue_key = ?1",
            [queue.as_bytes().as_slice()],
        )?;
        Ok(removed)
    }

    fn removed_rows(
        &self,
        sql: &str,
        parameters: impl rusqlite::Params,
    ) -> Result<Vec<Removed>, IntroStoreError> {
        let mut statement = self.connection.prepare(sql)?;
        let rows = statement.query_map(parameters, |row| {
            let key: Vec<u8> = row.get(1)?;
            let size: i64 = row.get(3)?;
            Ok((row.get::<_, i64>(0)?, key, row.get::<_, i64>(2)?, size))
        })?;
        let mut removed = Vec::new();
        for row in rows {
            let (id, key, linking, size) = row?;
            let queue = <[u8; 32]>::try_from(key.as_slice())
                .map(IntroQueueKey::new)
                .map_err(|_| {
                    IntroStoreError("a stored queue key has the wrong length".to_owned())
                })?;
            removed.push(Removed {
                id: IntroBlobId(id),
                queue,
                kind: if linking == 0 {
                    QueueKind::Stranger
                } else {
                    QueueKind::Linking
                },
                size: u64::try_from(size).unwrap_or(0),
            });
        }
        Ok(removed)
    }
}
