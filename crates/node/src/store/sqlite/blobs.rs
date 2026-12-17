// SPDX-License-Identifier: AGPL-3.0-only
//! Blob storage of the `SQLite` adapter: the [`MailboxStore`] implementation,
//! its quota and the health write probe.

use std::collections::HashMap;

use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::{SqliteInner, SqliteMailboxStore, confirm};
use crate::store::{
    Corruption, MailboxStore, Occupancy, ProvenBlob, PutOutcome, PutRules, StoreError, lock,
    within_budget,
};

/// Tables owned by blob storage (schema 4).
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

/// Bytes of blob data already stored, in all and per mailbox.
pub(super) struct StoredBytes {
    /// The sum over every mailbox.
    pub total: u64,
    /// The sum of each mailbox that holds a blob.
    pub per_mailbox: HashMap<MailboxId, u64>,
}

/// The stored lengths, read once when the store opens.
///
/// # Errors
/// [`StoreError`] when the query fails or the database is corrupt.
pub(super) fn stored_bytes(conn: &Connection) -> Result<StoredBytes, StoreError> {
    let mut statement =
        conn.prepare("SELECT mailbox_id, SUM(len) FROM blobs GROUP BY mailbox_id")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut stored = StoredBytes {
        total: 0,
        per_mailbox: HashMap::new(),
    };
    for row in rows {
        let (mailbox_id, sum) = row?;
        let mailbox_id =
            MailboxId::from_slice(&mailbox_id).map_err(|_| Corruption::BlobMailboxIdLength)?;
        // A negative sum means a corrupt database. Treating it as 0 would
        // reset the quota (fail open), so refuse to start instead.
        let sum = Corruption::NegativeMailboxBlobSize.unsigned(sum)?;
        stored.total = stored
            .total
            .checked_add(sum)
            .ok_or(Corruption::TotalBlobSizeOverflow)?;
        stored.per_mailbox.insert(mailbox_id, sum);
    }
    Ok(stored)
}

/// A stored blob length as a size in memory (the largest `usize` on a target
/// narrower than 64 bits, which no budget admits).
fn blob_len_in_memory(stored: i64) -> Result<usize, Corruption> {
    Corruption::NegativeBlobSize
        .unsigned(stored)
        .map(|len| usize::try_from(len).unwrap_or(usize::MAX))
}

impl MailboxStore for SqliteMailboxStore {
    fn put(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
    ) -> Result<PutOutcome, StoreError> {
        self.put_under(mailbox_id, write, &PutRules::strictest())
    }

    /// The order inside the transaction (ADR 0021 section 2.5 steps 7 and 8):
    /// the held digest and the confirmed set are both read on every path; a
    /// confirmed digest is answered as applied, then a held one; only then the
    /// floor (without replica treatment, for a digest not in the set) and last
    /// the quota, so a confirmed digest at the byte cap is still answered as
    /// applied and `QUOTA_EXCEEDED` never tells it apart. This transaction
    /// decides: a confirm that commits after the write check's own reading
    /// cannot let a confirmed blob in.
    fn put_under(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
        rules: &PutRules,
    ) -> Result<PutOutcome, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner {
            conn,
            total_bytes,
            mailbox_bytes,
            registered: _,
            commits: _,
            share: _,
        } = &mut *guard;
        let len = write.blob().len() as u64;
        // Immediate: the duplicate check, the quota check (blob count, node
        // bytes and mailbox bytes) and the insert are one step even when a
        // second process writes the same file. The caller checked the write
        // proof before this point, so a forged write never reaches the quota.
        let tx = confirm::begin_immediate(conn)?;
        let duplicate: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM blobs WHERE mailbox_id = ?1 AND digest = ?2)",
            params![
                mailbox_id.as_bytes().as_slice(),
                write.digest().as_bytes().as_slice()
            ],
            |row| row.get(0),
        )?;
        let confirmed =
            confirm::is_confirmed_in(&tx, mailbox_id, write.digest().as_bytes(), rules.horizon)?;
        if confirmed {
            return Ok(PutOutcome::Confirmed);
        }
        if duplicate {
            return Ok(PutOutcome::Duplicate);
        }
        if !rules.replica && write.proof().timestamp_ms() < confirm::floor_in(&tx, mailbox_id)? {
            return Ok(PutOutcome::BelowFloor);
        }
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let total = *total_bytes;
        let mailbox_total = mailbox_bytes.get(mailbox_id).copied().unwrap_or(0);
        let occupancy = Occupancy {
            mailbox_blobs: Corruption::NegativeBlobCount.unsigned(count)?,
            mailbox_bytes: mailbox_total,
            node_bytes: total,
        };
        if !self.limits.admits(self.mailbox_byte_cap, occupancy, len) {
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
        // After the commit: a write that failed or rolled back counts nothing.
        *total_bytes = total + len;
        mailbox_bytes.insert(*mailbox_id, mailbox_total + len);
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
        let stored: Vec<(i64, i64)> = stmt
            .query_map(
                params![
                    mailbox_id.as_bytes().as_slice(),
                    i64::try_from(max_blobs).unwrap_or(i64::MAX)
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .collect::<Result<_, _>>()?;
        let rows = stored
            .into_iter()
            .map(|(seq, len)| Ok((seq, blob_len_in_memory(len)?)))
            .collect::<Result<Vec<_>, StoreError>>()?;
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
        Ok(Corruption::NegativeBlobCount.unsigned(count)?)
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
    use crate::store::StoreLimits;
    use crate::store::tests::{
        LIMITS, TWO_SLOT_LIMITS, a_retry_is_recognised_at_the_byte_cap,
        a_writer_at_the_byte_cap_is_refused_and_another_mailbox_still_accepts, contract,
        duplicates, id, proof_for, put, quota, write_probe_leaves_mailboxes_and_quota_alone,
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
        assert!(matches!(
            store.check_writable(),
            Err(StoreError::Database(_))
        ));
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
        // A database of this node's own schema (every table, schema number 4),
        // then a row with a negative length written behind the store's back.
        drop(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute(
                "INSERT INTO blobs (mailbox_id, len, blob, digest, proof)
                 VALUES (?1, -5, x'00', zeroblob(32), zeroblob(72))",
                [id(1).as_bytes().as_slice()],
            )
            .unwrap();
        }
        let err = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::Corrupt(Corruption::NegativeMailboxBlobSize)
            ),
            "{err}"
        );
    }

    fn two_slot_store(path: &std::path::Path) -> SqliteMailboxStore {
        SqliteMailboxStore::open(path, TWO_SLOT_LIMITS).unwrap()
    }

    /// The bytes the database holds for a mailbox, summed from the stored
    /// lengths.
    fn stored_bytes(store: &SqliteMailboxStore, mailbox_id: &MailboxId) -> u64 {
        let sum: i64 = lock(&store.inner)
            .conn
            .query_row(
                "SELECT COALESCE(SUM(len), 0) FROM blobs WHERE mailbox_id = ?1",
                [mailbox_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        u64::try_from(sum).unwrap()
    }

    /// The bytes the store has counted for a mailbox in memory.
    fn counted_bytes(store: &SqliteMailboxStore, mailbox_id: &MailboxId) -> u64 {
        lock(&store.inner)
            .mailbox_bytes
            .get(mailbox_id)
            .copied()
            .unwrap_or(0)
    }

    #[test]
    fn sqlite_store_refuses_a_writer_at_the_byte_cap_and_another_mailbox_still_accepts() {
        let dir = tempfile::tempdir().unwrap();
        a_writer_at_the_byte_cap_is_refused_and_another_mailbox_still_accepts(&two_slot_store(
            &dir.path().join("mailboxes.db"),
        ));
    }

    #[test]
    fn sqlite_store_recognises_a_retry_at_the_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        a_retry_is_recognised_at_the_byte_cap(&two_slot_store(&dir.path().join("mailboxes.db")));
    }

    #[test]
    fn sqlite_store_keeps_the_byte_cap_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let store = two_slot_store(&path);
            assert_eq!(put(&store, &id(1), &[0; 50]), PutOutcome::Stored);
        }
        // The lengths come from the stored rows: the full mailbox is still full,
        // and the other one still has its share.
        let store = two_slot_store(&path);
        assert_eq!(put(&store, &id(1), &[1; 1]), PutOutcome::QuotaExceeded);
        assert_eq!(put(&store, &id(2), &[2; 50]), PutOutcome::Stored);
    }

    #[test]
    fn sqlite_store_refuses_to_start_when_a_mailbox_holds_more_than_the_room_the_shares_leave() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
            assert_eq!(put(&store, &id(1), &[0; 90]), PutOutcome::Stored);
        }
        // The same node restarted with two slots: the share is 50, the mailbox
        // holds 90, and the total has no remainder to hold the 40 bytes over.
        let err = SqliteMailboxStore::open(&path, TWO_SLOT_LIMITS).unwrap_err();
        let message = pigeon_platform::error_chain::chain_text(&err);
        assert!(message.contains("40 bytes"), "{message}");
        // The total it names starts the node, and so does the old setting.
        assert!(message.contains("at least 180"), "{message}");
        assert!(message.contains("at most 1"), "{message}");
        let limits = StoreLimits {
            max_total_bytes: 180,
            ..TWO_SLOT_LIMITS
        };
        let store = SqliteMailboxStore::open(&path, limits).unwrap();
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 90]]);
        drop(store);
        assert!(SqliteMailboxStore::open(&path, LIMITS).is_ok());
    }

    #[test]
    fn sqlite_store_keeps_a_mailbox_over_its_share_when_the_remainder_of_the_total_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
            assert_eq!(put(&store, &id(1), &[0; 51]), PutOutcome::Stored);
        }
        // Total 101 over two slots: the share is 50 and one byte is left over,
        // which is the byte the mailbox holds above its share.
        let limits = StoreLimits {
            max_total_bytes: 101,
            ..TWO_SLOT_LIMITS
        };
        let store = SqliteMailboxStore::open(&path, limits).unwrap();
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 51]]);
        assert_eq!(put(&store, &id(1), &[1; 1]), PutOutcome::QuotaExceeded);
        assert_eq!(put(&store, &id(2), &[2; 50]), PutOutcome::Stored);
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
    }

    #[test]
    fn sqlite_store_counts_each_mailbox_as_the_stored_lengths_after_puts_and_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        {
            let store = two_slot_store(&path);
            for (mailbox, blob) in [(1, &[0; 10][..]), (1, &[1; 25]), (2, &[2; 7])] {
                assert_eq!(put(&store, &id(mailbox), blob), PutOutcome::Stored);
            }
            // A duplicate and a refusal change no count.
            assert_eq!(put(&store, &id(1), &[0; 10]), PutOutcome::Duplicate);
            assert_eq!(put(&store, &id(1), &[3; 30]), PutOutcome::QuotaExceeded);
            for mailbox in [id(1), id(2), id(3)] {
                assert_eq!(
                    counted_bytes(&store, &mailbox),
                    stored_bytes(&store, &mailbox)
                );
            }
            assert_eq!(counted_bytes(&store, &id(1)), 35);
        }
        let store = two_slot_store(&path);
        for mailbox in [id(1), id(2), id(3)] {
            assert_eq!(
                counted_bytes(&store, &mailbox),
                stored_bytes(&store, &mailbox)
            );
        }
        assert_eq!(counted_bytes(&store, &id(1)), 35);
        assert_eq!(counted_bytes(&store, &id(2)), 7);
    }

    #[test]
    fn sqlite_store_counts_nothing_for_a_put_whose_insert_failed() {
        let dir = tempfile::tempdir().unwrap();
        let store = two_slot_store(&dir.path().join("mailboxes.db"));
        lock(&store.inner)
            .conn
            .execute_batch(
                "CREATE TRIGGER refuse_insert BEFORE INSERT ON blobs
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .unwrap();
        let proof = proof_for(&id(1), &[0; 50]);
        assert!(matches!(
            store.put(&id(1), &ProvenBlob::new(&[0; 50], proof)),
            Err(StoreError::Database(_))
        ));
        assert_eq!(counted_bytes(&store, &id(1)), 0);
        lock(&store.inner)
            .conn
            .execute_batch("DROP TRIGGER refuse_insert;")
            .unwrap();
        // Nothing was counted for the failed write, so the whole share is free.
        assert_eq!(put(&store, &id(1), &[0; 50]), PutOutcome::Stored);
    }

    #[test]
    fn sqlite_store_refuses_a_database_with_a_negative_length_in_one_mailbox() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        drop(two_slot_store(&path));
        {
            let conn = Connection::open(&path).unwrap();
            for (mailbox, len) in [(1_u8, 40_i64), (2, -5)] {
                conn.execute(
                    "INSERT INTO blobs (mailbox_id, len, blob, digest, proof)
                     VALUES (?1, ?2, x'00', randomblob(32), zeroblob(72))",
                    params![id(mailbox).as_bytes().as_slice(), len],
                )
                .unwrap();
            }
        }
        // The node total is 35, positive: only the per-mailbox count sees it.
        let err = SqliteMailboxStore::open(&path, TWO_SLOT_LIMITS).unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::Corrupt(Corruption::NegativeMailboxBlobSize)
            ),
            "{err}"
        );
    }

    /// A negative stored length that the open cannot see (the sum of its mailbox
    /// stays positive) is refused by the read that meets it, never served as an
    /// oversized blob that hides every later one.
    #[test]
    fn sqlite_store_get_refuses_a_row_with_a_negative_stored_length() {
        let (_dir, store) = sqlite();
        assert_eq!(put(&store, &id(1), &[7; 40]), PutOutcome::Stored);
        assert_eq!(put(&store, &id(1), &[8; 10]), PutOutcome::Stored);
        assert_eq!(store.get(&id(1), 10, 1000).unwrap().len(), 2, "control");
        lock(&store.inner)
            .conn
            .execute("UPDATE blobs SET len = -1 WHERE len = 10", [])
            .unwrap();

        assert!(matches!(
            store.get(&id(1), 10, 1000),
            Err(StoreError::Corrupt(Corruption::NegativeBlobSize))
        ));
    }

    /// Many writers start at one moment on one mailbox with room for five of
    /// them: the check and the insert are one step under the store's lock, so
    /// exactly five are stored, however the threads interleave. A check that
    /// read the bytes before taking the lock would let more in; that kill
    /// depends on timing, so the writers wait on a barrier and the proofs are
    /// signed before it.
    #[test]
    fn sqlite_store_lets_in_exactly_the_writers_that_fit_when_many_write_at_once() {
        const WRITERS: u8 = 16;
        let dir = tempfile::tempdir().unwrap();
        let store = two_slot_store(&dir.path().join("mailboxes.db"));
        let barrier = std::sync::Barrier::new(usize::from(WRITERS));
        let outcomes: Vec<PutOutcome> = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|n| {
                    let (store, barrier) = (&store, &barrier);
                    scope.spawn(move || {
                        // Cap 50, blobs of 10: five fit.
                        let blob = [n; 10];
                        let proof = proof_for(&id(1), &blob);
                        barrier.wait();
                        store.put(&id(1), &ProvenBlob::new(&blob, proof)).unwrap()
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|writer| writer.join().unwrap())
                .collect()
        });
        let stored = outcomes
            .iter()
            .filter(|outcome| **outcome == PutOutcome::Stored)
            .count();
        assert_eq!(stored, 5, "{outcomes:?}");
        assert_eq!(store.blob_count(&id(1)).unwrap(), 5);
        assert_eq!(counted_bytes(&store, &id(1)), stored_bytes(&store, &id(1)));
    }
}
