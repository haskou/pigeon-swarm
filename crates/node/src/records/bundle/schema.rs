// SPDX-License-Identifier: AGPL-3.0-only
//! The tables of the device bundles and their row access (ADR 0014 sections
//! 2.6 and 2.10). The one-time prekey tables are `prekeys::pool`'s.
//!
//! **The writer key is stored with the bundle.** A bundle is served and counted
//! as a floor only while its writer is the active holder of its device id; a
//! row of any other key (a purge that lost a race against a write) is dead
//! weight that the next accepted write replaces.
//!
//! These functions take the connection of an open transaction and never begin,
//! commit or roll back one.

use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::limits::CURVE_PUBLIC_KEY_BYTES;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, params};

use crate::records::RecordStoreError;
use crate::records::database::guard_table;
use crate::records::device_floors;
use crate::records::prekeys::pool;

/// The table. `record` is the received `DeviceBundle`, canonical, unchanged;
/// its version is read back by decoding it. The floor of the key that wrote it
/// is not here: it is the key's row in `device_floors`, which outlives this one.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_bundles (
    account_id BLOB NOT NULL CHECK (length(account_id) = 32),
    device_id  INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 127),
    writer_key BLOB NOT NULL CHECK (length(writer_key) = 33),
    record     BLOB NOT NULL,
    PRIMARY KEY (account_id, device_id)
) WITHOUT ROWID;
";

/// Creates the bundle and prekey tables if they are missing, and makes each
/// refuse a row for an account without an `IdentityDoc` (the race of
/// `versioned::open_database`: a write verified just before its account was
/// removed must not be stored after it). Called by every store that opens the
/// file, so removing an account can delete from the tables whichever opened
/// first.
pub(in crate::records) fn create_tables(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(SCHEMA)?;
    device_floors::create_table(connection)?;
    pool::create_tables(connection)?;
    let tables = ["device_bundles", device_floors::TABLE];
    for table in tables.into_iter().chain(pool::TABLES) {
        guard_table(connection, table)?;
    }
    Ok(())
}

/// A stored bundle: the bytes served and the version read from them.
#[derive(Debug)]
pub(super) struct StoredBundle {
    pub(super) record: Vec<u8>,
    pub(super) version: u64,
}

/// The bundle of device `device_id` of `account_id` if `writer_key` wrote it.
/// A row that does not decode, or that disagrees with its own key columns, is
/// [`RecordStoreError::CorruptRecord`]: never "no row" and never repaired.
pub(super) fn read_written_by(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    writer_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
) -> Result<Option<StoredBundle>, RecordStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = connection
        .query_row(
            "SELECT writer_key, record FROM device_bundles
             WHERE account_id = ?1 AND device_id = ?2",
            params![account_id.as_slice(), device_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((stored_writer, record)) = row else {
        return Ok(None);
    };
    if stored_writer.as_slice() != writer_key.as_slice() {
        return Ok(None);
    }
    let bundle = DeviceBundle::decode(&record).map_err(|_| RecordStoreError::CorruptRecord)?;
    if bundle.account_id != *account_id
        || bundle.device_id != device_id
        || bundle.device_auth_public_key != *writer_key
    {
        return Err(RecordStoreError::CorruptRecord);
    }
    Ok(Some(StoredBundle {
        record,
        version: bundle.version,
    }))
}

/// Inserts or replaces the bundle of device `device_id` of `account_id`.
pub(super) fn write(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    writer_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
    record: &[u8],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "INSERT INTO device_bundles (account_id, device_id, writer_key, record)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (account_id, device_id) DO UPDATE SET
             writer_key = excluded.writer_key, record = excluded.record",
        params![
            account_id.as_slice(),
            device_id,
            writer_key.as_slice(),
            record
        ],
    )?;
    Ok(())
}

/// Deletes the bundle of device `device_id` of `account_id` if `writer_key`
/// wrote it.
pub(super) fn delete_written_by(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    writer_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "DELETE FROM device_bundles WHERE account_id = ?1 AND device_id = ?2 AND writer_key = ?3",
        params![account_id.as_slice(), device_id, writer_key.as_slice()],
    )?;
    Ok(())
}

/// Deletes every bundle, every pool and every floor of `account_id`, through
/// `connection`, which belongs to the caller's open transaction: the removal of
/// an account commits or rolls back with the `IdentityDoc` it removes.
/// The floors go here or with the key a checkpoint floor drops from the join
/// ([`device_floors::delete_for_key`]), never with a purge.
pub(in crate::records) fn delete_account(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    pool::delete_for_account(connection, account_id)?;
    device_floors::delete_for_account(connection, account_id)?;
    connection.execute(
        "DELETE FROM device_bundles WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    Ok(())
}
