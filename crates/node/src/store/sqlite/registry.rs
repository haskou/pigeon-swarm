// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox key registry of the `SQLite` adapter: the [`MailboxRegistry`]
//! implementation over the `mailbox_keys` table.
//!
//! Every key is re-validated in canonical form when it is read, and an
//! existing key is never replaced (see [`crate::registry`]).

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::mailbox::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::SqliteMailboxStore;
use crate::{
    registry::{MailboxRegistry, RegisterOutcome, outcome_for},
    store::{StoreError, lock},
};

/// Tables owned by the registry.
pub(super) const SCHEMA: &str = "
-- The read key of each registered mailbox: the 33-byte canonical serialization
-- of a device authentication public key (see `registry`).
CREATE TABLE IF NOT EXISTS mailbox_keys (
    mailbox_id BLOB PRIMARY KEY,
    public_key BLOB NOT NULL
) WITHOUT ROWID;
";

impl MailboxRegistry for SqliteMailboxStore {
    fn register(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
    ) -> Result<RegisterOutcome, StoreError> {
        let inner = lock(&self.inner);
        // One atomic statement: a key that is already there is never replaced,
        // even when another process registers the same mailbox at the same time.
        let inserted = inner.conn.execute(
            "INSERT OR IGNORE INTO mailbox_keys (mailbox_id, public_key) VALUES (?1, ?2)",
            params![mailbox_id.as_bytes().as_slice(), key.serialize().as_slice()],
        )?;
        if inserted == 1 {
            return Ok(RegisterOutcome::Registered);
        }
        let existing = read_registered_key(&inner.conn, mailbox_id)?;
        Ok(outcome_for(existing.as_ref(), key))
    }

    fn register_within_quota(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
        max_mailboxes: u64,
    ) -> Result<RegisterOutcome, StoreError> {
        let inner = lock(&self.inner);
        // The count and the insert are one statement, so another process that
        // registers at the same time cannot push the table past the quota. The
        // quota is bound as a signed 64-bit integer, the only integer SQLite has;
        // a value beyond it is clamped, which cannot be reached by any real count.
        let quota = i64::try_from(max_mailboxes).unwrap_or(i64::MAX);
        let inserted = inner.conn.execute(
            "INSERT OR IGNORE INTO mailbox_keys (mailbox_id, public_key)
             SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM mailbox_keys) < ?3",
            params![
                mailbox_id.as_bytes().as_slice(),
                key.serialize().as_slice(),
                quota
            ],
        )?;
        if inserted == 1 {
            return Ok(RegisterOutcome::Registered);
        }
        // Nothing was inserted: the mailbox is already there, or the table is full.
        // Rows are never removed, so a mailbox absent now was absent when the
        // statement ran and the quota is the reason.
        match read_registered_key(&inner.conn, mailbox_id)? {
            Some(existing) => Ok(outcome_for(Some(&existing), key)),
            None => Ok(RegisterOutcome::QuotaExceeded),
        }
    }

    fn read_key(&self, mailbox_id: &MailboxId) -> Result<Option<DeviceAuthPublicKey>, StoreError> {
        read_registered_key(&lock(&self.inner).conn, mailbox_id)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        let count: i64 =
            lock(&self.inner)
                .conn
                .query_row("SELECT COUNT(*) FROM mailbox_keys", [], |row| row.get(0))?;
        u64::try_from(count)
            .map_err(|_| StoreError("corrupt database: a negative mailbox count".to_owned()))
    }
}

/// The stored key, checked for canonical form on the way out: a corrupt row
/// is an error, never "no key" and never a key that verifies by accident.
fn read_registered_key(
    conn: &Connection,
    mailbox_id: &MailboxId,
) -> Result<Option<DeviceAuthPublicKey>, StoreError> {
    let stored: Option<Vec<u8>> = conn
        .query_row(
            "SELECT public_key FROM mailbox_keys WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    stored
        .map(|bytes| {
            DeviceAuthPublicKey::from_serialized(&bytes).map_err(|_| {
                StoreError("corrupt database: a registered mailbox key is not canonical".to_owned())
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device_auth::DeviceAuthKey;

    use super::{super::tests::sqlite, *};
    use crate::store::tests::{LIMITS, id};

    #[test]
    fn sqlite_registry_contract() {
        crate::registry::tests::contract(&sqlite().1);
    }

    #[test]
    fn sqlite_registry_quota_contract() {
        crate::registry::tests::quota_contract(&sqlite().1);
    }

    #[test]
    fn sqlite_registry_quota_counts_mailboxes_registered_by_another_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let first = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        let second = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(
            first.register_within_quota(&id(1), &key, 1).unwrap(),
            RegisterOutcome::Registered
        );
        // The other handle sees the mailbox in the count, not only in its own writes.
        assert_eq!(
            second.register_within_quota(&id(2), &key, 1).unwrap(),
            RegisterOutcome::QuotaExceeded
        );
    }

    /// Threads on two separate connections to one database file, all racing
    /// for a quota smaller than the number of attempts: exactly the quota
    /// succeeds (spec §4.5; the count and the insert are one statement).
    #[test]
    fn concurrent_registrations_on_two_handles_never_exceed_the_quota() {
        use std::sync::{Arc, Barrier};

        const THREADS: u8 = 8;
        const ATTEMPTS_PER_THREAD: u8 = 6;
        const QUOTA: u64 = 10;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let handles = [
            Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
            Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
        ];
        let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let start = Arc::new(Barrier::new(usize::from(THREADS)));
        let workers: Vec<_> = (0..THREADS)
            .map(|thread| {
                let handle = Arc::clone(&handles[usize::from(thread) % handles.len()]);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    (0..ATTEMPTS_PER_THREAD)
                        .map(|attempt| {
                            // Every attempt is a distinct new mailbox.
                            let mailbox = id(thread * ATTEMPTS_PER_THREAD + attempt);
                            handle.register_within_quota(&mailbox, &key, QUOTA).unwrap()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let outcomes: Vec<RegisterOutcome> = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect();

        let count = |wanted: RegisterOutcome| {
            outcomes
                .iter()
                .filter(|outcome| **outcome == wanted)
                .count() as u64
        };
        assert_eq!(outcomes.len(), usize::from(THREADS * ATTEMPTS_PER_THREAD));
        assert_eq!(count(RegisterOutcome::Registered), QUOTA);
        assert_eq!(
            count(RegisterOutcome::QuotaExceeded),
            u64::from(THREADS * ATTEMPTS_PER_THREAD) - QUOTA
        );
        for handle in &handles {
            assert_eq!(handle.mailbox_count().unwrap(), QUOTA);
        }
    }

    #[test]
    fn sqlite_registry_keeps_keys_across_a_restart_and_between_handles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let first = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(
            first.register(&id(1), &key).unwrap(),
            RegisterOutcome::Registered
        );
        // A second handle (the node process while a tool registers) sees it at once.
        let second = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(first.read_key(&id(1)).unwrap(), Some(key));
        assert_eq!(second.read_key(&id(1)).unwrap(), Some(key));
        drop((first, second));
        let reopened = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(reopened.read_key(&id(1)).unwrap(), Some(key));
    }

    #[test]
    fn sqlite_registry_refuses_a_stored_key_that_is_not_canonical() {
        let (_dir, store) = sqlite();
        // Wrong type byte, too short, too long, empty.
        for bytes in [vec![6_u8; 33], vec![5_u8; 32], vec![5_u8; 34], vec![]] {
            lock(&store.inner)
                .conn
                .execute(
                    "INSERT OR REPLACE INTO mailbox_keys (mailbox_id, public_key) VALUES (?1, ?2)",
                    params![id(1).as_bytes().as_slice(), bytes],
                )
                .unwrap();
            let err = store.read_key(&id(1)).unwrap_err();
            assert!(err.to_string().contains("not canonical"), "{err}");
        }
    }
}
