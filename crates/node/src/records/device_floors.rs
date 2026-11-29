// SPDX-License-Identifier: AGPL-3.0-only
//! The floors of a device key's bundles and prekey batches (ADR 0014 sections 2.6, "The purge
//! deletes the bytes and the keys, never the floors", 2.9 and 2.10).
//!
//! **One row per (account, device authentication key)**: the highest accepted bundle `version`
//! and batch `sequence`, nothing else. Both are raised in the transaction of the accepted
//! write, which read them in that same transaction, so a concurrent writer cannot lower them.
//!
//! **The floor belongs to the key, not to the device id.** A new holder of a reused id starts
//! at its own floor, and the purge of a key that stops being the active holder deletes the
//! bundle and the pool but never this row; the row goes with the account, or with the key when
//! a checkpoint floor drops it from the join (row D22, spec §4.9.10): no list the node holds
//! lists that key again, so no bundle of it is accepted and the floor has nothing left to
//! guard. **Bounded by the join**: a row is written only for the active holder of a device
//! id, and deleted in the commit that drops its key, so an account has at most
//! `MAX_DEVICE_ENTRIES` rows.
//!
//! These functions take the connection of an open transaction and never begin, commit or roll
//! back one.

use pigeon_proto::directory::limits::CURVE_PUBLIC_KEY_BYTES;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::{RecordStoreError, delete_guard};

/// The table. Both numbers are the `u64` as eight big-endian bytes (`SQLite`
/// integers are signed, and equal-length big-endian blobs sort as numbers);
/// `NULL` means that the key never published that kind of record.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_floors (
    account_id     BLOB NOT NULL CHECK (length(account_id) = 32),
    device_key     BLOB NOT NULL CHECK (length(device_key) = 33),
    bundle_version BLOB CHECK (bundle_version IS NULL OR length(bundle_version) = 8),
    batch_sequence BLOB CHECK (batch_sequence IS NULL OR length(batch_sequence) = 8),
    PRIMARY KEY (account_id, device_key)
) WITHOUT ROWID;
";

/// The table that may only have rows for an account with an `IdentityDoc`
/// (see `versioned::open_database`).
pub(in crate::records) const TABLE: &str = "device_floors";

/// Creates the table if it is missing.
pub(in crate::records) fn create_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(SCHEMA)?;
    Ok(())
}

/// What a key's floor row holds; a key without a row has neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::records) struct DeviceFloor {
    /// The highest bundle version this key had accepted.
    pub(in crate::records) bundle_version: Option<u64>,
    /// The highest batch sequence this key had accepted.
    pub(in crate::records) batch_sequence: Option<u64>,
}

/// The two columns of a floor row as stored: absent, or eight big-endian bytes.
type StoredFloor = (Option<Vec<u8>>, Option<Vec<u8>>);

/// The floor of the key `device_key` of `account_id`, whether or not that key
/// is the active holder of an id today.
pub(in crate::records) fn read(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
) -> Result<DeviceFloor, RecordStoreError> {
    let row: Option<StoredFloor> = connection
        .query_row(
            "SELECT bundle_version, batch_sequence FROM device_floors
             WHERE account_id = ?1 AND device_key = ?2",
            params![account_id.as_slice(), device_key.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((bundle_version, batch_sequence)) = row else {
        return Ok(DeviceFloor::default());
    };
    Ok(DeviceFloor {
        bundle_version: number_of(bundle_version)?,
        batch_sequence: number_of(batch_sequence)?,
    })
}

fn number_of(stored: Option<Vec<u8>>) -> Result<Option<u64>, RecordStoreError> {
    stored
        .map(|bytes| {
            bytes
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| RecordStoreError::CorruptRecord)
        })
        .transpose()
}

/// Raises the bundle version of the key's row to `version`, creating the row.
/// A version that is not above the stored one changes nothing.
pub(in crate::records) fn raise_bundle_version(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
    version: u64,
) -> Result<(), RecordStoreError> {
    connection.execute(
        "INSERT INTO device_floors (account_id, device_key, bundle_version)
         VALUES (?1, ?2, ?3)
         ON CONFLICT (account_id, device_key) DO UPDATE SET
             bundle_version = excluded.bundle_version
         WHERE device_floors.bundle_version IS NULL
            OR device_floors.bundle_version < excluded.bundle_version",
        params![
            account_id.as_slice(),
            device_key.as_slice(),
            version.to_be_bytes().as_slice()
        ],
    )?;
    Ok(())
}

/// Raises the batch sequence of the key's row to `sequence`, creating the row.
/// A sequence that is not above the stored one changes nothing.
pub(in crate::records) fn raise_batch_sequence(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
    sequence: u64,
) -> Result<(), RecordStoreError> {
    connection.execute(
        "INSERT INTO device_floors (account_id, device_key, batch_sequence)
         VALUES (?1, ?2, ?3)
         ON CONFLICT (account_id, device_key) DO UPDATE SET
             batch_sequence = excluded.batch_sequence
         WHERE device_floors.batch_sequence IS NULL
            OR device_floors.batch_sequence < excluded.batch_sequence",
        params![
            account_id.as_slice(),
            device_key.as_slice(),
            sequence.to_be_bytes().as_slice()
        ],
    )?;
    Ok(())
}

/// Deletes the floor row of the key `device_key` of `account_id`, through
/// `connection`, which belongs to the caller's open transaction: the commit
/// that drops the key from the join (module documentation). One of the two
/// deletions of a floor row, with [`delete_for_account`].
pub(in crate::records) fn delete_for_key(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_key: &[u8; CURVE_PUBLIC_KEY_BYTES],
) -> Result<(), RecordStoreError> {
    // Dropping a key from the join is a removal helper: it deletes exactly the
    // row of that key, in the caller's transaction.
    delete_guard::with_deletes(connection, || {
        connection.execute(
            "DELETE FROM device_floors WHERE account_id = ?1 AND device_key = ?2",
            params![account_id.as_slice(), device_key.as_slice()],
        )?;
        Ok(())
    })
}

/// Deletes every floor row of `account_id`, through `connection`, which belongs
/// to the caller's open transaction (the removal of an account). One of the two
/// deletions of a floor row, with [`delete_for_key`].
pub(in crate::records) fn delete_for_account(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "DELETE FROM device_floors WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    Ok(())
}
