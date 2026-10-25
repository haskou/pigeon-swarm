// SPDX-License-Identifier: AGPL-3.0-only
//! Blob storage of the `SQLite` adapter: the [`MailboxStore`] implementation,
//! its quota and the health write probe.

use pigeon_proto::mailbox::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use super::{SqliteInner, SqliteMailboxStore};
use crate::store::{MailboxStore, ProvenBlob, PutOutcome, StoreError, lock, within_budget};

/// Tables owned by blob storage (schema v3).
///
/// `digest` is the `SHA-256` of the blob and `proof` the 72 stored bytes of the
/// write proof (ADR 0021 section 2.5 step 8). The unique index is the
/// duplicate check of step 7: one blob per digest in a mailbox, and it makes
/// the lookup a single index probe.
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS blobs (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id BLOB NOT NULL,
    len        INTEGER NOT NULL,
    blob       BLOB NOT NULL,
    digest     BLOB NOT NULL CHECK (length(digest) = 32),
    proof      BLOB NOT NULL CHECK (length(proof) = 72)
);
CREATE INDEX IF NOT EXISTS blobs_by_mailbox ON blobs (mailbox_id, seq);
CREATE UNIQUE INDEX IF NOT EXISTS blobs_by_mailbox_digest ON blobs (mailbox_id, digest);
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
    fn put(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
    ) -> Result<PutOutcome, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, total_bytes } = &mut *guard;
        let len = write.blob().len() as u64;
        // Immediate: the duplicate check, the quota count and the insert are one
        // step even when a second process writes the same file.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let duplicate: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM blobs WHERE mailbox_id = ?1 AND digest = ?2)",
            params![
                mailbox_id.as_bytes().as_slice(),
                write.digest().as_bytes().as_slice()
            ],
            |row| row.get(0),
        )?;
        if duplicate {
            return Ok(PutOutcome::Duplicate);
        }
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
            "INSERT INTO blobs (mailbox_id, len, blob, digest, proof)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                mailbox_id.as_bytes().as_slice(),
                i64::try_from(len).unwrap_or(i64::MAX),
                write.blob(),
                write.digest().as_bytes().as_slice(),
                write.proof().to_stored_bytes().as_slice(),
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
        LIMITS, contract, duplicates, id, proof_for, put, quota,
        write_probe_leaves_mailboxes_and_quota_alone,
    };
    use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};

    #[test]
    fn sqlite_store_contract() {
        contract(&sqlite().1);
    }

    #[test]
    fn sqlite_store_quota() {
        quota(&sqlite().1);
    }

    #[test]
    fn sqlite_store_duplicates() {
        duplicates(&sqlite().1);
    }

    #[test]
    fn sqlite_store_keeps_the_proof_and_the_digest_with_the_blob() {
        let (_dir, store) = sqlite();
        let proof = proof_for(&id(1), b"blob");
        store.put(&id(1), &ProvenBlob::new(b"blob", proof)).unwrap();
        let (digest, stored): (Vec<u8>, Vec<u8>) = lock(&store.inner)
            .conn
            .query_row("SELECT digest, proof FROM blobs", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(
            BlobDigest::from_bytes(&digest).unwrap(),
            BlobDigest::of(b"blob")
        );
        assert_eq!(
            MailboxWriteProof::from_stored_bytes(&stored).unwrap(),
            proof
        );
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
            assert_eq!(put(&store, &id(1), &[0; 90]), PutOutcome::Stored);
        }
        let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 90]]);
        // 90 of 100 bytes were used before the restart.
        assert_eq!(put(&store, &id(2), &[0; 11]), PutOutcome::QuotaExceeded);
    }

    #[test]
    fn sqlite_store_refuses_a_database_with_a_negative_total() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute(
                "INSERT INTO blobs (mailbox_id, len, blob, digest, proof)
                 VALUES (?1, -5, x'00', zeroblob(32), zeroblob(72))",
                [id(1).as_bytes().as_slice()],
            )
            .unwrap();
        }
        let err = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();
        assert!(err.to_string().contains("negative total"), "{err}");
    }
}
