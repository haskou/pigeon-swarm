// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `DeviceList` store: one table, one row per
//! account, a write decided outside the locks and stored in one `BEGIN IMMEDIATE`
//! transaction (see [`write_path`](crate::records::write_path)).
//!
//! Why `IMMEDIATE`: the row is read again and rewritten. A deferred transaction
//! that read first and wrote later could be refused when another handle
//! (another process, the node and a tool) committed in between, and worse could
//! store a decision made on a row that is no longer current. `IMMEDIATE` takes
//! the write lock before the read, so the floor and the join the decision used
//! are the ones that get replaced, or the decision is made again (ADR 0014
//! section 2.5 step 6), and two writers with the same tombstone apply it once.

use std::path::Path;
use std::sync::Arc;

use crate::directory::NodeGate;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use super::decision::{Change, StoredList, peek};
use super::ports::{AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope};
use super::publication::DeviceListPublication;
use crate::records::database::RecordDatabase;
use crate::records::device_floors;
use crate::records::members::Members;
use crate::records::write_path;
use crate::records::{RecordFormat, RecordStoreError};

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
/// an account commits or rolls back with the `IdentityDoc` it removes.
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
    /// The node's one verification gate, shared by every record store.
    gate: NodeGate,
    database: RecordDatabase,
    /// The members of the network in memory, for the set of a private one.
    pub(super) members: Option<Arc<Members>>,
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
    /// the bundle and the pool of a key that stops being active. `gate` is the
    /// node's one verification gate (`DirectoryStores::open_for`).
    ///
    /// The database is opened as every record store opens it
    /// (`RecordDatabase::open`): WAL mode with `synchronous = FULL`, every
    /// table and guard trigger created, so a floor or a tombstone lost to a
    /// power cut cannot happen (ADR 0014 section 2.10, "a floor that is dropped
    /// ... is a rollback hole") and a commit is durable before the node answers.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        keys: Arc<dyn AccountKeyLookup>,
        purge: Arc<dyn DevicePurge>,
        gate: NodeGate,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            keys,
            purge,
            gate,
            database: RecordDatabase::open(path)?,
            members: None,
        })
    }

    /// The same store, which keeps `members` in step with its file.
    #[must_use]
    pub(crate) fn with_members(self, members: Option<Arc<Members>>) -> Self {
        Self { members, ..self }
    }

    /// Stores what `change` says, purges every key in `no_longer_active` (the
    /// keys that stopped being active, in ascending id order) and deletes the
    /// floor rows of every key in `dropped` (the keys the change drops from
    /// the join, so the rows stay bounded by the entries of the join, spec
    /// §4.9.10), inside `transaction`.
    pub(super) fn apply(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        change: &Change,
        no_longer_active: &[(DeviceId, DeviceAuthPublicKey)],
        dropped: &[DeviceAuthPublicKey],
    ) -> Result<(), RecordStoreError> {
        write_row(transaction, account_id, change)?;
        let scope = PurgeScope::new(transaction);
        for (device_id, key) in no_longer_active {
            self.purge.purge(&scope, account_id, *device_id, key)?;
        }
        for key in dropped {
            device_floors::delete_for_key(transaction, account_id.as_bytes(), &key.serialize())?;
        }
        Ok(())
    }

    /// Tells the purge hook that the keys in `no_longer_active` are gone for
    /// good, after the commit (see [`DevicePurge::purged`]).
    pub(super) fn purged_after_commit(
        &self,
        account_id: &AccountId,
        no_longer_active: &[(DeviceId, DeviceAuthPublicKey)],
    ) {
        for (device_id, _) in no_longer_active {
            self.purge.purged(account_id.as_bytes(), device_id.get());
        }
    }
}

impl DeviceListStore for SqliteDeviceListStore {
    fn publish(&self, record: &[u8]) -> Result<PublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(PublishOutcome::Invalid(error)),
        };
        // One slot for the whole request: the lookup of the keys (a cold one
        // verifies the stored document) and the decision share one permit.
        let mut slot = self.gate.slot();
        // Before the lock: see `AccountKeyLookup`. The write path re-checks the
        // keys inside the transaction.
        let Some(keys) = self.keys.account_keys(&header.account_id, &mut slot)? else {
            return Ok(PublishOutcome::UnknownAccount);
        };
        let publication = DeviceListPublication::new(self, record, header, &keys);
        write_path::publish(&self.database, &publication, &mut slot)
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        Ok(self
            .database
            .reader()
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
        // No key lookup: see `DeviceListStore::join`.
        let connection = self.database.reader();
        Ok(read_row(&connection, account_id)?.map(|stored| stored.join))
    }
}

/// The active holder of `device_id` of `account_id` in the join stored in the
/// file that `connection` is open on, read through `connection`. The bundle and
/// prekey store calls it inside its write transaction to check that the writer
/// it authorized earlier is still the holder.
///
/// # Errors
/// [`RecordStoreError::CorruptJoin`] and its kin, as for
/// [`DeviceListStore::join`]: a writer is never authorized from state that
/// cannot be trusted.
pub(in crate::records) fn active_device_in(
    connection: &Connection,
    account_id: &AccountId,
    device_id: DeviceId,
) -> Result<Option<RemoteDevice>, RecordStoreError> {
    Ok(read_row(connection, account_id.as_bytes())?
        .and_then(|stored| stored.join.active_device(device_id)))
}

/// The active holder of each device id of `account_id`, the lowest id first, in the
/// join stored in the file that `connection` is open on; none without a list.
///
/// # Errors
/// As for [`active_device_in`].
pub(in crate::records) fn active_devices_in(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<Vec<(DeviceId, DeviceAuthPublicKey)>, RecordStoreError> {
    Ok(read_row(connection, account_id)?
        .map(|stored| stored.join.devices().active())
        .unwrap_or_default())
}

/// The row of `account_id`, with every check of a write: the join in its
/// canonical form, the format a format, the record at the join's version. A row
/// that fails one is an error, never "no row" and never repaired.
///
/// The account is the bytes the caller names, compared with the account inside
/// the stored state (`DeviceListJoin::from_stored_for_account`): no key is looked
/// up or verified, so a read never takes a verification permit.
pub(in crate::records) fn read_row(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<Option<StoredList>, RecordStoreError> {
    let row: Option<(Vec<u8>, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT record, format, join_state FROM device_lists WHERE account_id = ?1",
            [account_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((record, format, join_state)) = row else {
        return Ok(None);
    };
    let join = DeviceListJoin::from_stored_for_account(&join_state, account_id)
        .map_err(RecordStoreError::CorruptJoin)?;
    let format = u8::try_from(format)
        .ok()
        .and_then(RecordFormat::new)
        .ok_or(RecordStoreError::InconsistentRow)?;
    let header = peek(&record).map_err(|_| RecordStoreError::InconsistentRow)?;
    if header.version != join.version() || header.account_id != *account_id {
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
