// SPDX-License-Identifier: AGPL-3.0-only
//! Blob storage of the `SQLite` adapter: the [`MailboxStore`] implementation,
//! its quota and the health write probe.

use pigeon_proto::mailbox::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::{SqliteInner, SqliteMailboxStore};
use crate::store::{MailboxStore, PutOutcome, StoreError, lock, within_budget};

/// Tables owned by blob storage.
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS blobs (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id BLOB NOT NULL,
    len        INTEGER NOT NULL,
    blob       BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS blobs_by_mailbox ON blobs (mailbox_id, seq);
-- One row, rewritten by `check_writable`: a real write for the health probe
-- that never touches mailboxes or quota.
CREATE TABLE IF NOT EXISTS write_probe (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    beats INTEGER NOT NULL
);
";

/// Bytes of blob data already stored, read once when the store opens.
///
/// # Errors
/// [`StoreError`] when the query fails or the database is corrupt.
pub(super) fn stored_total_bytes(conn: &Connection) -> Result<u64, StoreError> {
    let total: i64 = conn.query_row("SELECT COALESCE(SUM(len), 0) FROM blobs", [], |row| {
        row.get(0)
    })?;
    // A negative sum means a corrupt database. Treating it as 0 would reset
    // the quota (fail open), so refuse to start instead.
    u64::try_from(total).map_err(|_| {
        StoreError("corrupt database: negative total blob size, refusing to start".to_owned())
    })
}

impl MailboxStore for SqliteMailboxStore {
    fn put(&self, mailbox_id: &MailboxId, blob: &[u8]) -> Result<PutOutcome, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, total_bytes } = &mut *guard;
        let len = blob.len() as u64;
        let tx = conn.transaction()?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let total = *total_bytes;
        if u64::try_from(count).unwrap_or(u64::MAX) >= u64::from(self.limits.max_blobs_per_mailbox)
            || total.saturating_add(len) > self.limits.max_total_bytes
        {
            return Ok(PutOutcome::QuotaExceeded);
        }
        tx.execute(
            "INSERT INTO blobs (mailbox_id, len, blob) VALUES (?1, ?2, ?3)",
            params![
                mailbox_id.as_bytes().as_slice(),
                i64::try_from(len).unwrap_or(i64::MAX),
                blob
            ],
        )?;
        tx.commit()?;
        *total_bytes = total + len;
        Ok(PutOutcome::Stored)
    }

    fn get(
        &self,
        mailbox_id: &MailboxId,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let inner = lock(&self.inner);
        // Sizes first, so at most `max_bytes` of blob data is ever loaded.
        let mut stmt = inner.conn.prepare_cached(
            "SELECT seq, len FROM blobs WHERE mailbox_id = ?1 ORDER BY seq LIMIT ?2",
        )?;
        let rows: Vec<(i64, usize)> = stmt
            .query_map(
                params![
                    mailbox_id.as_bytes().as_slice(),
                    i64::try_from(max_blobs).unwrap_or(i64::MAX)
                ],
                |row| {
                    let len: i64 = row.get(1)?;
                    Ok((row.get(0)?, usize::try_from(len).unwrap_or(usize::MAX)))
                },
            )?
            .collect::<Result<_, _>>()?;
        let n = within_budget(rows.iter().map(|&(_, len)| len), max_blobs, max_bytes);
        let mut blobs = Vec::with_capacity(n);
        for &(seq, _) in &rows[..n] {
            let blob: Option<Vec<u8>> = inner
                .conn
                .query_row("SELECT blob FROM blobs WHERE seq = ?1", [seq], |row| {
                    row.get(0)
                })
                .optional()?;
            blobs.extend(blob);
        }
        Ok(blobs)
    }

    fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        let inner = lock(&self.inner);
        let count: i64 = inner.conn.query_row(
            "SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    fn check_writable(&self) -> Result<(), StoreError> {
        let inner = lock(&self.inner);
        inner.conn.execute(
            "INSERT INTO write_probe (id, beats) VALUES (1, 1)
             ON CONFLICT (id) DO UPDATE SET beats = beats + 1",
            [],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{super::tests::sqlite, *};
    use crate::store::tests::{
        LIMITS, contract, id, quota, write_probe_leaves_mailboxes_and_quota_alone,
    };

    #[test]
    fn sqlite_store_contract() {
        contract(&sqlite().1);
    }

    #[test]
    fn sqlite_store_quota() {
        quota(&sqlite().1);
    }

    #[test]
    fn sqlite_store_write_probe_leaves_mailboxes_and_quota_alone() {
        write_probe_leaves_mailboxes_and_quota_alone(&sqlite().1);
    }

    #[test]
    fn sqlite_store_write_probe_fails_when_the_database_refuses_writes() {
        let (_dir, store) = sqlite();
        store.check_writable().unwrap();
        // `query_only` makes SQLite refuse every write like a read-only disk.
        lock(&store.inner)
            .conn
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();
        assert!(store.check_writable().is_err());
        lock(&store.inner)
            .conn
            .execute_batch("PRAGMA query_only = OFF;")
            .unwrap();
        store.check_writable().unwrap();
    }

    #[test]
    fn sqlite_store_persists_and_restores_the_byte_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
            assert_eq!(store.put(&id(1), &[0; 90]).unwrap(), PutOutcome::Stored);
        }
        let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 90]]);
        // 90 of 100 bytes were used before the restart.
        assert_eq!(
            store.put(&id(2), &[0; 11]).unwrap(),
            PutOutcome::QuotaExceeded
        );
    }

    #[test]
    fn sqlite_store_refuses_a_database_with_a_negative_total() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute(
                "INSERT INTO blobs (mailbox_id, len, blob) VALUES (?1, -5, x'00')",
                [id(1).as_bytes().as_slice()],
            )
            .unwrap();
        }
        let err = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();
        assert!(err.to_string().contains("negative total"), "{err}");
    }
}
