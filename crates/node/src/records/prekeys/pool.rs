// SPDX-License-Identifier: AGPL-3.0-only
//! The tables of the one-time prekey pools (ADR 0014 sections 2.6 and 2.10):
//! per device, the key that wrote the pool, the digest of the last accepted
//! batch with the count of its keys the node did not add, and the unserved keys
//! in arrival order. The sequence floor is not
//! here: it is the key's row in `device_floors`, which a purge keeps.
//!
//! **The writer key is stored with the pool**, so a purge removes only what the
//! revoked key wrote, and a pool left by a key that is no longer the active
//! holder is never served and never counted as a floor.
//!
//! These functions take the connection of an open transaction and never begin,
//! commit or roll back one.

use pigeon_proto::directory::OneTimePrekey;
use pigeon_proto::directory::limits::{CURVE_PUBLIC_KEY_BYTES, MAX_ONE_TIME_PREKEYS_PER_PUBLISH};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::rate::TargetDevice;
use crate::records::RecordStoreError;
use crate::records::delete_guard;

/// The tables. `position` is never reused, so the oldest key is the lowest
/// position.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS prekey_pools (
    account_id  BLOB NOT NULL CHECK (length(account_id) = 32),
    device_id   INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 127),
    writer_key  BLOB NOT NULL CHECK (length(writer_key) = 33),
    body_digest BLOB NOT NULL CHECK (length(body_digest) = 32),
    rejected    INTEGER NOT NULL CHECK (rejected >= 0),
    PRIMARY KEY (account_id, device_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS one_time_prekeys (
    position   INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL CHECK (length(account_id) = 32),
    device_id  INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 127),
    prekey_id  INTEGER NOT NULL CHECK (prekey_id BETWEEN 0 AND 4294967295),
    public_key BLOB NOT NULL CHECK (length(public_key) = 33),
    UNIQUE (account_id, device_id, prekey_id)
);
";

/// The tables whose rows may only exist for an account that has an
/// `IdentityDoc` (see `versioned::open_database`).
pub(in crate::records) const TABLES: [&str; 2] = ["prekey_pools", "one_time_prekeys"];

/// Creates the tables if they are missing.
pub(in crate::records) fn create_tables(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(SCHEMA)?;
    Ok(())
}

/// What a device's pool remembers of the batches it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::records) struct PoolState {
    /// The device key that published the pool.
    pub(in crate::records) writer_key: [u8; CURVE_PUBLIC_KEY_BYTES],
    /// SHA-256 of the last accepted request body (ADR 0014 section 2.10), the
    /// only thing that tells an identical retry from a fork at its sequence.
    pub(in crate::records) body_digest: [u8; 32],
    /// How many keys of that batch were not added; an identical retry answers
    /// this count again (ADR 0014 section 2.6 rule 3). At most
    /// `MAX_ONE_TIME_PREKEYS_PER_PUBLISH`, which a read checks.
    pub(in crate::records) rejected: u32,
}

/// The state of the pool of `target`, whoever wrote it.
pub(in crate::records) fn read_state(
    connection: &Connection,
    target: &TargetDevice,
) -> Result<Option<PoolState>, RecordStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT writer_key, body_digest, rejected FROM prekey_pools
             WHERE account_id = ?1 AND device_id = ?2",
            params![target.account_id.as_slice(), target.device_id.get()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((writer_key, body_digest, rejected)) = row else {
        return Ok(None);
    };
    let rejected = u32::try_from(rejected)
        .ok()
        .filter(|count| *count as usize <= MAX_ONE_TIME_PREKEYS_PER_PUBLISH)
        .ok_or(RecordStoreError::CorruptRecord)?;
    Ok(Some(PoolState {
        writer_key: writer_key
            .try_into()
            .map_err(|_| RecordStoreError::CorruptRecord)?,
        body_digest: body_digest
            .try_into()
            .map_err(|_| RecordStoreError::CorruptRecord)?,
        rejected,
    }))
}

/// Inserts or rewrites the state of the pool of `target`.
pub(super) fn write_state(
    connection: &Connection,
    target: &TargetDevice,
    state: &PoolState,
) -> Result<(), RecordStoreError> {
    connection.execute(
        "INSERT INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (account_id, device_id) DO UPDATE SET
             writer_key = excluded.writer_key,
             body_digest = excluded.body_digest,
             rejected = excluded.rejected",
        params![
            target.account_id.as_slice(),
            target.device_id.get(),
            state.writer_key.as_slice(),
            state.body_digest.as_slice(),
            state.rejected
        ],
    )?;
    Ok(())
}

/// How many unserved keys the pool of `target` holds.
pub(super) fn len(connection: &Connection, target: &TargetDevice) -> Result<u32, RecordStoreError> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2",
        params![target.account_id.as_slice(), target.device_id.get()],
        |row| row.get(0),
    )?;
    u32::try_from(count).map_err(|_| RecordStoreError::CorruptRecord)
}

/// Appends `prekey` to the pool of `target`; `false` when its id is already in
/// the pool (nothing is stored).
pub(super) fn insert_key(
    connection: &Connection,
    target: &TargetDevice,
    prekey: &OneTimePrekey,
) -> Result<bool, RecordStoreError> {
    let inserted = connection.execute(
        "INSERT OR IGNORE INTO one_time_prekeys (account_id, device_id, prekey_id, public_key)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            target.account_id.as_slice(),
            target.device_id.get(),
            prekey.id,
            prekey.public_key.as_slice()
        ],
    )?;
    Ok(inserted == 1)
}

/// Removes and returns the oldest key of the pool of `target`.
pub(in crate::records) fn take_oldest(
    connection: &Connection,
    target: &TargetDevice,
) -> Result<Option<OneTimePrekey>, RecordStoreError> {
    let row: Option<(i64, u32, Vec<u8>)> = connection
        .query_row(
            "SELECT position, prekey_id, public_key FROM one_time_prekeys
             WHERE account_id = ?1 AND device_id = ?2 ORDER BY position LIMIT 1",
            params![target.account_id.as_slice(), target.device_id.get()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((position, id, public_key)) = row else {
        return Ok(None);
    };
    let public_key = public_key
        .try_into()
        .map_err(|_| RecordStoreError::CorruptRecord)?;
    // Serving a key is a removal helper: it deletes exactly the row it read,
    // in the caller's transaction.
    delete_guard::with_deletes(connection, || {
        connection.execute(
            "DELETE FROM one_time_prekeys WHERE position = ?1",
            [position],
        )?;
        Ok(())
    })?;
    Ok(Some(OneTimePrekey { id, public_key }))
}

/// Deletes the unserved keys of `target`.
pub(super) fn delete_keys(
    connection: &Connection,
    target: &TargetDevice,
) -> Result<(), RecordStoreError> {
    // Replacing a pool of another key is a removal helper: it deletes the old
    // pool's keys in the caller's transaction.
    delete_guard::with_deletes(connection, || {
        connection.execute(
            "DELETE FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2",
            params![target.account_id.as_slice(), target.device_id.get()],
        )?;
        Ok(())
    })
}

/// Deletes the pool of device `device_id` of `account_id` if `writer_key` wrote
/// it: the keys, then the state (the purge of a revoked key).
pub(in crate::records) fn delete_written_by(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    writer_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "DELETE FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2
         AND EXISTS (SELECT 1 FROM prekey_pools AS pool
                     WHERE pool.account_id = ?1 AND pool.device_id = ?2 AND pool.writer_key = ?3)",
        params![account_id.as_slice(), device_id, writer_key.as_slice()],
    )?;
    connection.execute(
        "DELETE FROM prekey_pools WHERE account_id = ?1 AND device_id = ?2 AND writer_key = ?3",
        params![account_id.as_slice(), device_id, writer_key.as_slice()],
    )?;
    Ok(())
}

/// Deletes every pool of `account_id`: the keys, then the states.
pub(in crate::records) fn delete_for_account(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "DELETE FROM one_time_prekeys WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    connection.execute(
        "DELETE FROM prekey_pools WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    Ok(())
}
