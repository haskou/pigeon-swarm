// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `DeviceList` store: one table, one row per
//! account, every write one `BEGIN IMMEDIATE` transaction.
//!
//! Why `IMMEDIATE`: the row is read, decided on and rewritten. A deferred
//! transaction that read first and wrote later could be refused when another
//! handle (another process, the node and a tool) committed in between, and
//! worse could decide on a row that is no longer current. `IMMEDIATE` takes the
//! write lock before the read, so the floor and the join the decision used are
//! the ones that get replaced (ADR 0014 section 2.5 step 6), and two writers
//! with the same tombstone apply it once.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::decision::{Change, StoredList, decide, peek};
use super::format::RecordFormat;
use super::ports::{AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope};
use crate::records::RecordStoreError;
use crate::store::lock;

/// How long a write waits for another handle's write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The table. `join_state` is `DeviceListJoin::to_bytes`; the floor is its
/// version, the only copy of the number (a second copy could disagree).
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_lists (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 32),
    record     BLOB NOT NULL,
    format     INTEGER NOT NULL CHECK (format BETWEEN 1 AND 255),
    join_state BLOB NOT NULL
) WITHOUT ROWID;
";

/// Creates the `device_lists` table if it is missing. The `IdentityDoc` store
/// calls it so that removing an account can delete the row whichever store was
/// opened first.
pub(in crate::records) fn create_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(SCHEMA)?;
    Ok(())
}

/// Deletes the list, the join and the floor of `account_id` through
/// `connection`, which belongs to the caller's open transaction: the removal of
/// an account (PS-352) commits or rolls back with the `IdentityDoc` it removes.
pub(in crate::records) fn delete_row(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<bool, RecordStoreError> {
    let deleted = connection.execute(
        "DELETE FROM device_lists WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    Ok(deleted > 0)
}

/// The node's `DeviceList` store on a `SQLite` file.
pub struct SqliteDeviceListStore {
    keys: Arc<dyn AccountKeyLookup>,
    purge: Arc<dyn DevicePurge>,
    connection: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteDeviceListStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteDeviceListStore")
            .finish_non_exhaustive()
    }
}

impl SqliteDeviceListStore {
    /// Opens (and creates, if needed) the store in the database at `path`.
    /// `keys` supplies the keys of the stored `IdentityDoc`s and `purge` removes
    /// the bundle and the pool of a key that stops being active.
    ///
    /// The database is in WAL mode with `synchronous = FULL`: a floor or a
    /// tombstone lost to a power cut is a rollback hole (ADR 0014 section
    /// 2.10, "a floor that is dropped ... is a rollback hole"), so a commit is
    /// durable before the node answers.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        keys: Arc<dyn AccountKeyLookup>,
        purge: Arc<dyn DevicePurge>,
    ) -> Result<Self, RecordStoreError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        // `journal_mode` returns a row, so it cannot go through `execute_batch`.
        connection.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        connection.execute_batch("PRAGMA synchronous = FULL;")?;
        create_table(&connection)?;
        Ok(Self {
            keys,
            purge,
            connection: Mutex::new(connection),
        })
    }

    /// Stores what `change` says and purges every key that stopped being
    /// active, inside `transaction`.
    fn apply(
        &self,
        transaction: &Transaction<'_>,
        keys: &AccountKeys,
        previous: Option<&StoredList>,
        change: &Change,
    ) -> Result<(), RecordStoreError> {
        write_row(transaction, keys.account_id(), change)?;
        let Some(previous) = previous else {
            return Ok(());
        };
        let scope = PurgeScope::new(transaction);
        for (device_id, key) in change.join.no_longer_active(&previous.join) {
            self.purge
                .purge(&scope, keys.account_id(), device_id, &key)?;
        }
        Ok(())
    }
}

impl DeviceListStore for SqliteDeviceListStore {
    fn publish(&self, record: &[u8]) -> Result<PublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(PublishOutcome::Invalid(error)),
        };
        // Before the lock: see `AccountKeyLookup`.
        let Some(keys) = self.keys.account_keys(&header.account_id)? else {
            return Ok(PublishOutcome::UnknownAccount);
        };
        let mut connection = lock(&self.connection);
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = read_row(&transaction, &keys)?;
        let verdict = decide(stored.as_ref(), record, header, &keys)?;
        if let Some(change) = &verdict.change {
            self.apply(&transaction, &keys, stored.as_ref(), change)?;
        }
        // Dropping the transaction on an error above rolls everything back,
        // the purge included.
        transaction.commit()?;
        Ok(verdict.outcome)
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        Ok(lock(&self.connection)
            .query_row(
                "SELECT record FROM device_lists WHERE account_id = ?1",
                [account_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn join(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<DeviceListJoin>, RecordStoreError> {
        let Some(keys) = self.keys.account_keys(account_id)? else {
            return Ok(None);
        };
        let connection = lock(&self.connection);
        Ok(read_row(&connection, &keys)?.map(|stored| stored.join))
    }
}

/// The row of the account of `keys`, with every check of a write: the join in
/// its canonical form, the format a format, the record at the join's version.
/// A row that fails one is an error, never "no row" and never repaired.
fn read_row(
    connection: &Connection,
    keys: &AccountKeys,
) -> Result<Option<StoredList>, RecordStoreError> {
    let row: Option<(Vec<u8>, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT record, format, join_state FROM device_lists WHERE account_id = ?1",
            [keys.account_id().as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((record, format, join_state)) = row else {
        return Ok(None);
    };
    let join = DeviceListJoin::from_bytes(&join_state, keys.account_id())
        .map_err(RecordStoreError::CorruptJoin)?;
    let format = u8::try_from(format)
        .ok()
        .and_then(RecordFormat::new)
        .ok_or(RecordStoreError::InconsistentRow)?;
    let header = peek(&record).map_err(|_| RecordStoreError::InconsistentRow)?;
    if header.version != join.version() || header.account_id != *keys.account_id().as_bytes() {
        return Err(RecordStoreError::InconsistentRow);
    }
    Ok(Some(StoredList {
        record,
        join,
        format,
    }))
}

/// Inserts or rewrites the row of `account_id`.
fn write_row(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    change: &Change,
) -> Result<(), RecordStoreError> {
    let join_state = change.join.to_bytes();
    let account = account_id.as_bytes().as_slice();
    let changed = match &change.record {
        Some(record) => transaction.execute(
            "INSERT INTO device_lists (account_id, record, format, join_state)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (account_id) DO UPDATE SET
                 record = excluded.record,
                 format = excluded.format,
                 join_state = excluded.join_state",
            params![account, record, change.format.get(), join_state],
        )?,
        None => transaction.execute(
            "UPDATE device_lists SET format = ?2, join_state = ?3 WHERE account_id = ?1",
            params![account, change.format.get(), join_state],
        )?,
    };
    if changed == 1 {
        Ok(())
    } else {
        // A tombstone to learn for a row that is not there.
        Err(RecordStoreError::InconsistentRow)
    }
}
