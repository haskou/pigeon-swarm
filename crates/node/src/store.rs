// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox storage: the [`MailboxStore`] port and two adapters.
//!
//! [`SqliteMailboxStore`] is the node's store (spec §4.1: persistence in
//! `SQLite`; it only ever holds ciphertext). [`MemoryMailboxStore`] is for unit
//! tests. Nothing is ever deleted to make room: a write that does not fit is
//! rejected with [`PutOutcome::QuotaExceeded`] (spec §4.5).
//!
//! Each adapter lives in its own module: `memory` and `sqlite` (which splits
//! blob storage from the mailbox key registry it also implements).

mod memory;
mod sqlite;

use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_proto::mailbox::MailboxId;

pub use memory::MemoryMailboxStore;
pub use sqlite::SqliteMailboxStore;

/// Quota applied to every write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// Most blob bytes the whole store may hold.
    pub max_total_bytes: u64,
    /// Most blobs in one mailbox.
    pub max_blobs_per_mailbox: u32,
}

/// Result of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// The blob is stored.
    Stored,
    /// There is no quota left; nothing was stored or deleted.
    QuotaExceeded,
}

/// A storage failure. Never carries blob contents.
#[derive(Debug, thiserror::Error)]
#[error("mailbox store failure: {0}")]
pub struct StoreError(String);

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self(err.to_string())
    }
}

/// Port: persistent mailboxes.
pub trait MailboxStore: Send + Sync {
    /// Appends `blob` to the mailbox unless the quota forbids it.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn put(&self, mailbox_id: &MailboxId, blob: &[u8]) -> Result<PutOutcome, StoreError>;

    /// Blobs of the mailbox, oldest first, at most `max_blobs` and `max_bytes`
    /// in total. Non-destructive. Unknown mailboxes are empty.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn get(
        &self,
        mailbox_id: &MailboxId,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError>;

    /// Number of blobs in the mailbox.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError>;

    /// Proves the backend can persist a write right now, without touching any
    /// mailbox or quota. The node calls this periodically for its health
    /// status (PS-099), so it must be cheap.
    ///
    /// # Errors
    /// [`StoreError`] when the write fails (read-only filesystem, disk full,
    /// corruption, lock timeout).
    fn check_writable(&self) -> Result<(), StoreError>;
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock cannot leave the data half-written: all
    // mutations happen in one step (memory) or in one transaction (SQLite).
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Selects the longest oldest-first prefix within both budgets.
fn within_budget(sizes: impl Iterator<Item = usize>, max_blobs: usize, max_bytes: usize) -> usize {
    let mut taken = 0;
    let mut bytes = 0_usize;
    for size in sizes {
        if taken == max_blobs || bytes.saturating_add(size) > max_bytes {
            break;
        }
        bytes += size;
        taken += 1;
    }
    taken
}

/// The [`MailboxStore`] contract every adapter must meet; each adapter's own
/// test module runs it.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const LIMITS: StoreLimits = StoreLimits {
        max_total_bytes: 100,
        max_blobs_per_mailbox: 3,
    };

    pub(crate) fn id(n: u8) -> MailboxId {
        MailboxId::new([n; 32])
    }

    /// The same contract for both adapters.
    pub(crate) fn contract(store: &dyn MailboxStore) {
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), [] as [Vec<u8>; 0]);
        assert_eq!(store.put(&id(1), b"a").unwrap(), PutOutcome::Stored);
        assert_eq!(store.put(&id(1), b"bb").unwrap(), PutOutcome::Stored);
        assert_eq!(store.put(&id(2), b"c").unwrap(), PutOutcome::Stored);
        assert_eq!(store.blob_count(&id(1)).unwrap(), 2);
        // Oldest first, per mailbox, non-destructive.
        for _ in 0..2 {
            assert_eq!(
                store.get(&id(1), 10, 1000).unwrap(),
                vec![b"a".to_vec(), b"bb".to_vec()]
            );
        }
        assert_eq!(store.get(&id(2), 10, 1000).unwrap(), vec![b"c".to_vec()]);
        // Count and byte budgets of a Get.
        assert_eq!(store.get(&id(1), 1, 1000).unwrap(), vec![b"a".to_vec()]);
        assert_eq!(store.get(&id(1), 10, 2).unwrap(), vec![b"a".to_vec()]);
        assert_eq!(store.get(&id(1), 10, 0).unwrap(), [] as [Vec<u8>; 0]);
    }

    pub(crate) fn quota(store: &dyn MailboxStore) {
        // Per-mailbox blob limit: 3.
        for _ in 0..3 {
            assert_eq!(store.put(&id(1), b"x").unwrap(), PutOutcome::Stored);
        }
        assert_eq!(store.put(&id(1), b"x").unwrap(), PutOutcome::QuotaExceeded);
        // Nothing was deleted to make room.
        assert_eq!(store.blob_count(&id(1)).unwrap(), 3);
        // Total byte limit: 100 (3 used).
        assert_eq!(
            store.put(&id(2), &[0; 98]).unwrap(),
            PutOutcome::QuotaExceeded
        );
        assert_eq!(store.put(&id(2), &[0; 97]).unwrap(), PutOutcome::Stored);
        assert_eq!(store.put(&id(3), b"y").unwrap(), PutOutcome::QuotaExceeded);
    }

    pub(crate) fn write_probe_leaves_mailboxes_and_quota_alone(store: &dyn MailboxStore) {
        assert_eq!(store.put(&id(1), &[0; 90]).unwrap(), PutOutcome::Stored);
        for _ in 0..3 {
            store.check_writable().unwrap();
        }
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 90]]);
        // The probe used no quota: 10 of 100 bytes are still free.
        assert_eq!(store.put(&id(2), &[0; 10]).unwrap(), PutOutcome::Stored);
    }
}
