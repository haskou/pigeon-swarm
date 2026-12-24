// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the handle store. Every function takes the connection of the
//! caller (the reader, or the open write transaction) and only reads; rows are
//! written in [`super::write`], the one write path.
//!
//! A record is **live** while `published_at` plus the lifetime of 90 days is not
//! before the clock (spec 3.6.5). Every count and every read takes the `cutoff`
//! (`now` minus the lifetime) and counts and serves live rows only: an expired
//! row that the write path has not deleted yet frees its slot and is never
//! served.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind, SignedHandleEntry};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, Row, params};

use crate::records::RecordStoreError;

/// Where a record sits: the network, the index and the key.
#[derive(Clone, Copy, Debug)]
pub(super) struct SlotKey<'a> {
    pub(super) network_id: &'a [u8],
    pub(super) kind: IndexKind,
    pub(super) index_key: &'a [u8; HANDLE_INDEX_KEY_BYTES],
}

/// The `index_kind` column of an index.
pub(super) const fn kind_code(kind: IndexKind) -> i64 {
    match kind {
        IndexKind::FullHandle => 1,
        IndexKind::Name => 2,
    }
}

/// The oldest `published_at` that is still live at `now`.
pub(super) const fn cutoff(now: u64) -> u64 {
    now.saturating_sub(HANDLE_ENTRY_LIFETIME_SECONDS)
}

/// A `u64` as the integer of a column; a value above `i64::MAX` is not a time
/// that a record can carry past its own checks.
pub(super) fn column(value: u64) -> Result<i64, RecordStoreError> {
    i64::try_from(value).map_err(|_| RecordStoreError::InconsistentRow)
}

/// The record an account holds under a key, as the floor of that key.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Held {
    pub(super) record: Vec<u8>,
    pub(super) kind: HandleKind,
    pub(super) version: u64,
    pub(super) published_at: u64,
}

/// The live record of `account_id` under `slot`, with its kind, version and
/// `published_at` read back from its bytes.
pub(super) fn held(
    connection: &Connection,
    slot: &SlotKey<'_>,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    cutoff: u64,
) -> Result<Option<Held>, RecordStoreError> {
    let row: Option<(Vec<u8>, i64)> = connection
        .query_row(
            "SELECT record, published_at FROM handle_records
             WHERE network_id = ?1 AND index_kind = ?2 AND index_key = ?3
                AND account_id = ?4 AND published_at >= ?5",
            params![
                slot.network_id,
                kind_code(slot.kind),
                slot.index_key.as_slice(),
                account_id.as_slice(),
                column(cutoff)?
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((record, published_at)) = row else {
        return Ok(None);
    };
    let fields = SignedHandleEntry::decode(&record)
        .map_err(|_| RecordStoreError::CorruptRecord)?
        .fields;
    if i64::try_from(fields.published_at) != Ok(published_at) {
        return Err(RecordStoreError::CorruptRecord);
    }
    Ok(Some(Held {
        record,
        kind: fields.kind,
        version: fields.version,
        published_at: fields.published_at,
    }))
}

/// How many live accounts hold a record under `slot`.
pub(super) fn live_under_key(
    connection: &Connection,
    slot: &SlotKey<'_>,
    cutoff: u64,
) -> Result<usize, RecordStoreError> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM handle_records
         WHERE network_id = ?1 AND index_kind = ?2 AND index_key = ?3 AND published_at >= ?4",
        params![
            slot.network_id,
            kind_code(slot.kind),
            slot.index_key.as_slice(),
            column(cutoff)?
        ],
        |row| row.get(0),
    )?;
    usize::try_from(count).map_err(|_| RecordStoreError::InconsistentRow)
}

/// How many live records `account_id` holds in `network_id`, under both index
/// kinds, entries and withdrawals alike (spec 3.6.4, per-account bound).
pub(super) fn live_for_account(
    connection: &Connection,
    network_id: &[u8],
    account_id: &[u8; ACCOUNT_ID_BYTES],
    cutoff: u64,
) -> Result<usize, RecordStoreError> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM handle_records
         WHERE account_id = ?1 AND network_id = ?2 AND published_at >= ?3",
        params![account_id.as_slice(), network_id, column(cutoff)?],
        |row| row.get(0),
    )?;
    usize::try_from(count).map_err(|_| RecordStoreError::InconsistentRow)
}

/// The encoded bytes of the handle records of `network_id`, under both index
/// kinds, entries and withdrawals alike (spec 3.6.4, the share). One row of
/// `handle_network_bytes` by its key, whatever the network holds. Rows that
/// expired and are not purged yet are in it, so it never counts less than the
/// live bytes; the caller purges and asks again before it relies on a full
/// share.
pub(super) fn network_bytes(
    connection: &Connection,
    network_id: &[u8],
) -> Result<u64, RecordStoreError> {
    let bytes: Option<i64> = connection
        .query_row(
            "SELECT bytes FROM handle_network_bytes WHERE network_id = ?1",
            [network_id],
            |row| row.get(0),
        )
        .optional()?;
    u64::try_from(bytes.unwrap_or(0)).map_err(|_| RecordStoreError::InconsistentRow)
}

/// A record with the account it belongs to.
pub(super) struct PageRow {
    pub(super) account_id: [u8; ACCOUNT_ID_BYTES],
    pub(super) record: Vec<u8>,
}

fn page_row(row: &Row<'_>) -> rusqlite::Result<(Vec<u8>, Vec<u8>)> {
    Ok((row.get(0)?, row.get(1)?))
}

/// At most `limit` live records under `slot`, in order of account id, after
/// `after` when it is given.
pub(super) fn page(
    connection: &Connection,
    slot: &SlotKey<'_>,
    after: Option<&[u8; ACCOUNT_ID_BYTES]>,
    cutoff: u64,
    limit: usize,
) -> Result<Vec<PageRow>, RecordStoreError> {
    let limit = i64::try_from(limit).map_err(|_| RecordStoreError::InconsistentRow)?;
    // The first page starts after the empty blob, which sorts below every id.
    let after: &[u8] = after.map_or(&[], |id| id.as_slice());
    let mut statement = connection.prepare(
        "SELECT account_id, record FROM handle_records
         WHERE network_id = ?1 AND index_kind = ?2 AND index_key = ?3
            AND published_at >= ?4 AND account_id > ?5
         ORDER BY account_id LIMIT ?6",
    )?;
    let rows = statement.query_map(
        params![
            slot.network_id,
            kind_code(slot.kind),
            slot.index_key.as_slice(),
            column(cutoff)?,
            after,
            limit
        ],
        page_row,
    )?;
    let mut out = Vec::new();
    for row in rows {
        let (account_id, record) = row?;
        let account_id = <[u8; ACCOUNT_ID_BYTES]>::try_from(account_id.as_slice())
            .map_err(|_| RecordStoreError::CorruptRecord)?;
        out.push(PageRow { account_id, record });
    }
    Ok(out)
}

/// Whether any row is expired at `cutoff`: the one index probe that decides if a
/// purge is worth a write.
pub(super) fn has_expired(connection: &Connection, cutoff: u64) -> Result<bool, RecordStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM handle_records WHERE published_at < ?1)",
        [column(cutoff)?],
        |row| row.get(0),
    )?)
}
