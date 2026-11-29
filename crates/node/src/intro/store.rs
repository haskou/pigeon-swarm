// SPDX-License-Identifier: AGPL-3.0-only
//! The intro blobs on disk (ADR 0021 section 2.7): one `SQLite` table of ciphertext,
//! in a database file of its own so that the intro budget and the mailbox quota never
//! draw on each other. A row holds the queue key, the slice of the budget (stranger
//! or linking), the time the node stored the blob and the blob. **It holds no source
//! prefix**: the link from a prefix to its blobs is kept in memory only
//! ([`super::ledger`]).
//!
//! **Storage policy**, the one of [`crate::storage_policy`] (spec section 3.3), so a
//! deleted or expired first message does not stay readable on the disk:
//! `secure_delete` ON (freed pages are zeroed), `journal_mode` DELETE (no WAL, whose
//! old frames keep superseded pages), `synchronous` FULL and `temp_store` MEMORY.
//! Every value is read back on open: a policy that did not take hold fails the open.
//! The store is one connection behind the service's lock. The file is not
//! `SQLCipher`; it holds ciphertext sealed by the senders.

use std::{path::Path, time::Duration};

use pigeon_proto::mailbox_v1::IntroQueueKey;
use rusqlite::{Connection, params};

use super::ledger::QueueKind;
use crate::storage_policy::{self, StoragePolicyError};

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
///
/// Each variant names its own level; a wrapped error is its `source`, printed
/// by `chain_text`.
#[derive(Debug, thiserror::Error)]
pub enum IntroStoreError {
    /// `SQLite` refused the policy pragmas or did not hold them.
    #[error("intro store failure: the storage policy was not applied")]
    Policy(#[from] StoragePolicyError),
    /// `SQLite` failed.
    #[error("intro store failure: the database failed")]
    Database(#[from] rusqlite::Error),
    /// A stored queue key is not 32 bytes: the database is damaged.
    #[error("intro store failure: a stored queue key has the wrong length")]
    QueueKeyLength,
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
        storage_policy::apply_policy(&connection)?;
        storage_policy::verify_policy(&connection)?;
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
    /// must not either (ADR 0021 section 2.7).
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
    /// of another queue is left alone. One transaction: a failure part way
    /// rolls back every delete of the call, so the caller, which gives the
    /// writers' shares back only on success, never keeps counting a blob that
    /// is gone (`intro/store_tests.rs`).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails; nothing is deleted then.
    pub fn delete_blobs(
        &self,
        queue: &IntroQueueKey,
        ids: &[IntroBlobId],
    ) -> Result<Vec<Removed>, IntroStoreError> {
        // `unchecked_transaction` because the store holds `&self`; nothing else
        // runs on this connection meanwhile, the service's state lock is held.
        let transaction = self.connection.unchecked_transaction()?;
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
        transaction.commit()?;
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
                .map_err(|_| IntroStoreError::QueueKeyLength)?;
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

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use pigeon_platform::error_chain::chain_text;

    use super::*;

    #[test]
    fn a_database_failure_names_itself_and_leaves_the_sqlite_error_to_the_source() {
        let error = IntroStoreError::from(rusqlite::Error::InvalidQuery);
        assert_eq!(
            error.to_string(),
            "intro store failure: the database failed"
        );
        assert_eq!(
            error.source().unwrap().to_string(),
            rusqlite::Error::InvalidQuery.to_string()
        );
        assert_eq!(
            chain_text(&error),
            format!(
                "intro store failure: the database failed: {}",
                rusqlite::Error::InvalidQuery
            )
        );
    }

    #[test]
    fn a_policy_failure_names_itself_and_leaves_the_policy_error_to_the_source() {
        let cause = StoragePolicyError::NotHeld {
            setting: "journal_mode",
            found: "wal".to_owned(),
            expected: "delete",
        };
        let expected = cause.to_string();
        let error = IntroStoreError::from(cause);
        assert_eq!(
            error.to_string(),
            "intro store failure: the storage policy was not applied"
        );
        assert_eq!(error.source().unwrap().to_string(), expected);
    }

    #[test]
    fn a_stored_queue_key_of_the_wrong_length_is_a_damaged_database_without_a_cause() {
        let store = IntroStore::open_in_memory().unwrap();
        store
            .connection
            .execute(
                "INSERT INTO intro_blobs (queue_key, linking, stored_at, blob) \
                 VALUES (x'0102', 0, 1, x'00')",
                [],
            )
            .unwrap();
        let error = store.delete_older_than(i64::MAX).unwrap_err();
        assert!(matches!(error, IntroStoreError::QueueKeyLength));
        assert_eq!(
            error.to_string(),
            "intro store failure: a stored queue key has the wrong length"
        );
        assert!(error.source().is_none());
    }
}
