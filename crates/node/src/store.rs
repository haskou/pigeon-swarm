// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox storage: the [`MailboxStore`] port and two adapters. [`SqliteMailboxStore`]
//! is the node's store (spec §4.1: it only ever holds ciphertext);
//! [`MemoryMailboxStore`] is for unit tests. Nothing is deleted to make room: a write
//! that does not fit is rejected with [`PutOutcome::QuotaExceeded`] (spec §4.5).
//!
//! **Every stored blob carries the write proof that admitted it** (ADR 0021 section 2.5
//! step 8: the 72-byte proof is stored with the blob so a replica can verify it later).
//! The port takes a [`ProvenBlob`]; whether the proof is valid is the caller's check
//! (`crate::mailbox_v1::write`), before the store is touched.
//!
//! Each adapter lives in its own module: `memory` and `sqlite`.

mod corruption;
mod mailbox_cap;
mod memory;
mod sqlite;

use std::{
    fmt,
    num::NonZeroU64,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{
    error::MailboxRegistrationError,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_proto::mailbox_id::MailboxId;

use crate::{mailbox_v1::replay::ConfirmHorizon, storage_policy::StoragePolicyError};

pub use corruption::Corruption;
pub use mailbox_cap::{MIN_MAILBOX_BYTES, MailboxCapError, Shortfall};
pub(crate) use mailbox_cap::{mailbox_byte_cap, mailbox_byte_cap_over};
pub use memory::MemoryMailboxStore;
pub use sqlite::SqliteMailboxStore;

/// Quota applied to every write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// Most blob bytes the whole store may hold.
    pub max_total_bytes: u64,
    /// Most blobs in one mailbox.
    pub max_blobs_per_mailbox: u32,
    /// `--max-mailboxes` when the node admits new mailboxes, `None` when it
    /// does not. With the mailboxes already held it sets how many ways the
    /// total is divided: no mailbox may hold more than its share
    /// (`mailbox_cap`).
    pub mailbox_slots: Option<NonZeroU64>,
}

/// Result of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// The blob is stored.
    Stored,
    /// The mailbox already holds a blob with this digest (the sender's own
    /// retry, ADR 0021 section 2.5 step 7); nothing was stored.
    Duplicate,
    /// There is no quota left; nothing was stored or deleted.
    QuotaExceeded,
    /// The digest is in the mailbox's confirmed set (ADR 0021 section 2.8);
    /// nothing was stored. Answered as applied, exactly like
    /// [`PutOutcome::Duplicate`], so a replaying relay does not learn that the
    /// reader confirmed it.
    Confirmed,
    /// A `Put` without replica treatment whose timestamp is below the
    /// mailbox's confirm floor; nothing was stored. Answered `DENIED`.
    BelowFloor,
}

/// The confirm rules a `Put` is stored under (ADR 0021 sections 2.5 step 7 and
/// 2.8), decided by the write check from the connection and the node's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutRules {
    /// Whether the request has replica treatment: the confirm floor does not
    /// apply to it.
    pub replica: bool,
    /// Which entries of the confirmed set still count.
    pub horizon: ConfirmHorizon,
}

impl PutRules {
    /// The rules of a [`MailboxStore::put`] that names none: a client `Put`
    /// (the floor applies) for which every entry of the confirmed set counts,
    /// the strictest reading.
    #[must_use]
    pub const fn strictest() -> Self {
        Self {
            replica: false,
            horizon: ConfirmHorizon::keeping_every_entry(),
        }
    }
}

/// A blob together with the write proof that admitted it (ADR 0021 section
/// 2.5).
///
/// The digest is computed here from the blob, so the one a store indexes
/// always belongs to the bytes it keeps. `Debug` shows the length and the
/// timestamp, never the blob or the signature.
#[derive(Clone, Copy)]
pub struct ProvenBlob<'a> {
    blob: &'a [u8],
    digest: BlobDigest,
    proof: MailboxWriteProof,
}

impl<'a> ProvenBlob<'a> {
    /// The blob with the proof that was verified for it.
    #[must_use]
    pub fn new(blob: &'a [u8], proof: MailboxWriteProof) -> Self {
        Self {
            blob,
            digest: BlobDigest::of(blob),
            proof,
        }
    }

    /// The blob with a proof the caller has just verified over `digest`, which
    /// must be the digest of `blob`: it saves hashing the blob a second time
    /// after the write check did. Only the write check calls it.
    pub(crate) const fn verified(
        blob: &'a [u8],
        digest: BlobDigest,
        proof: MailboxWriteProof,
    ) -> Self {
        Self {
            blob,
            digest,
            proof,
        }
    }

    /// The blob's bytes.
    #[must_use]
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    /// The `SHA-256` of the blob.
    #[must_use]
    pub const fn digest(&self) -> &BlobDigest {
        &self.digest
    }

    /// The write proof stored with the blob.
    #[must_use]
    pub const fn proof(&self) -> &MailboxWriteProof {
        &self.proof
    }
}

impl fmt::Debug for ProvenBlob<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvenBlob")
            .field("blob_len", &self.blob.len())
            .field("timestamp_ms", &self.proof.timestamp_ms())
            .finish_non_exhaustive()
    }
}

/// A storage failure. Never carries blob contents.
///
/// Each variant names its own level; a wrapped error is its `source`, printed
/// by `chain_text`.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// `SQLite` refused the policy pragmas or did not hold them.
    #[error("mailbox store failure: the storage policy was not applied")]
    Policy(#[from] StoragePolicyError),
    /// No fair share of the total can be given to each mailbox.
    #[error("mailbox store failure: the mailbox byte cap cannot be met")]
    MailboxCap(#[from] MailboxCapError),
    /// `SQLite` failed.
    #[error("mailbox store failure: the database failed")]
    Database(#[from] rusqlite::Error),
    /// The stand-in registration of the registry could not be made.
    #[error("mailbox store failure: cannot make the stand-in record")]
    StandIn(#[source] MailboxRegistrationError),
    /// A stored row is not what the store wrote; the fact is the `source`.
    #[error("mailbox store failure: corrupt database")]
    Corrupt(#[from] Corruption),
    /// The file is a database of another schema, or not one of this node's:
    /// nothing was written to it.
    #[error(
        "mailbox store failure: unsupported mailbox database schema {found}: \
         this node reads schema {supported}"
    )]
    UnsupportedSchema {
        /// The schema number (`PRAGMA user_version`) the file holds.
        found: i64,
        /// The only schema number this node reads.
        supported: i64,
    },
}

/// Port: persistent mailboxes.
pub trait MailboxStore: Send + Sync {
    /// Appends `write` to the mailbox, with its proof, unless the mailbox
    /// already holds a blob with the same digest ([`PutOutcome::Duplicate`]) or
    /// the quota forbids it. The duplicate check, the quota check and the write
    /// are one atomic step.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn put(&self, mailbox_id: &MailboxId, write: &ProvenBlob<'_>)
    -> Result<PutOutcome, StoreError>;

    /// Like [`Self::put`], under the confirm state of the mailbox (ADR 0021
    /// sections 2.5 step 7 and 2.8): inside the same atomic step, a digest in
    /// the confirmed set is [`PutOutcome::Confirmed`] and, without replica
    /// treatment, a timestamp below the confirm floor is
    /// [`PutOutcome::BelowFloor`], both before the quota. An adapter without a
    /// confirm state (the in-memory one of the unit tests) stores as `put`
    /// does; the write check runs the same rules before it calls the store.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn put_under(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
        rules: &PutRules,
    ) -> Result<PutOutcome, StoreError> {
        let _ = rules;
        self.put(mailbox_id, write)
    }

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
    /// status, so it must be cheap.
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

/// What a mailbox and the node hold before a write, in the units of the quota.
#[derive(Debug, Clone, Copy)]
struct Occupancy {
    /// Blobs in the mailbox.
    mailbox_blobs: u64,
    /// Bytes in the mailbox.
    mailbox_bytes: u64,
    /// Bytes in every mailbox of the node.
    node_bytes: u64,
}

impl StoreLimits {
    /// Whether a blob of `len` bytes may be added when the store holds
    /// `occupancy`: the blob count of the mailbox, the bytes of the node and
    /// the bytes of the mailbox (`mailbox_byte_cap`, derived at start) must all
    /// stay within their limits. One rule for every adapter.
    fn admits(&self, mailbox_byte_cap: u64, occupancy: Occupancy, len: u64) -> bool {
        occupancy.mailbox_blobs < u64::from(self.max_blobs_per_mailbox)
            && occupancy.node_bytes.saturating_add(len) <= self.max_total_bytes
            && occupancy.mailbox_bytes.saturating_add(len) <= mailbox_byte_cap
    }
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
    use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

    use super::*;

    pub(crate) const LIMITS: StoreLimits = StoreLimits {
        max_total_bytes: 100,
        max_blobs_per_mailbox: 3,
        mailbox_slots: None,
    };

    /// Two slots over 100 bytes: every mailbox may hold 50.
    pub(crate) const TWO_SLOT_LIMITS: StoreLimits = StoreLimits {
        max_total_bytes: 100,
        max_blobs_per_mailbox: 10,
        mailbox_slots: NonZeroU64::new(2),
    };

    pub(crate) fn id(n: u8) -> MailboxId {
        MailboxId::new([n; 32])
    }

    /// A real proof for `blob` in `mailbox_id`, signed by a fresh write key.
    /// The store keeps the proof without checking it, so any key serves.
    pub(crate) fn proof_for(mailbox_id: &MailboxId, blob: &[u8]) -> MailboxWriteProof {
        let key = MailboxWriteKey::generate_for_tests().unwrap();
        MailboxWriteProof::sign(&key, mailbox_id, 1_800_000_000_000, blob).unwrap()
    }

    /// Stores `blob` in `mailbox_id` with a real proof.
    pub(crate) fn put(store: &dyn MailboxStore, mailbox_id: &MailboxId, blob: &[u8]) -> PutOutcome {
        let proof = proof_for(mailbox_id, blob);
        store
            .put(mailbox_id, &ProvenBlob::new(blob, proof))
            .unwrap()
    }

    /// The same contract for both adapters.
    pub(crate) fn contract(store: &dyn MailboxStore) {
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), [] as [Vec<u8>; 0]);
        assert_eq!(put(store, &id(1), b"a"), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), b"bb"), PutOutcome::Stored);
        assert_eq!(put(store, &id(2), b"c"), PutOutcome::Stored);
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
        // Per-mailbox blob limit: 3 (distinct blobs, so none is a duplicate).
        for blob in [b"x", b"y", b"z"] {
            assert_eq!(put(store, &id(1), blob), PutOutcome::Stored);
        }
        assert_eq!(put(store, &id(1), b"w"), PutOutcome::QuotaExceeded);
        // Nothing was deleted to make room.
        assert_eq!(store.blob_count(&id(1)).unwrap(), 3);
        // Total byte limit: 100 (3 used).
        assert_eq!(put(store, &id(2), &[0; 98]), PutOutcome::QuotaExceeded);
        assert_eq!(put(store, &id(2), &[0; 97]), PutOutcome::Stored);
        assert_eq!(put(store, &id(3), b"y"), PutOutcome::QuotaExceeded);
    }

    /// A blob whose digest the mailbox already holds is not stored again, and
    /// the same bytes in another mailbox are a different blob (ADR 0021 section
    /// 2.5 step 7).
    pub(crate) fn duplicates(store: &dyn MailboxStore) {
        assert_eq!(put(store, &id(1), b"once"), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), b"once"), PutOutcome::Duplicate);
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
        assert_eq!(put(store, &id(2), b"once"), PutOutcome::Stored);
        // A duplicate is answered before the quota: a full mailbox still
        // recognises its own blob.
        assert_eq!(put(store, &id(1), b"two"), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), b"three"), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), b"four"), PutOutcome::QuotaExceeded);
        assert_eq!(put(store, &id(1), b"once"), PutOutcome::Duplicate);
    }

    pub(crate) fn write_probe_leaves_mailboxes_and_quota_alone(store: &dyn MailboxStore) {
        assert_eq!(put(store, &id(1), &[0; 90]), PutOutcome::Stored);
        for _ in 0..3 {
            store.check_writable().unwrap();
        }
        assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
        assert_eq!(store.get(&id(1), 10, 1000).unwrap(), vec![vec![0; 90]]);
        // The probe used no quota: 10 of 100 bytes are still free.
        assert_eq!(put(store, &id(2), &[0; 10]), PutOutcome::Stored);
    }

    /// One writer cannot take what the other mailbox is owed (spec section
    /// 4.5, "Mailbox byte share"); `store` has [`TWO_SLOT_LIMITS`].
    pub(crate) fn a_writer_at_the_byte_cap_is_refused_and_another_mailbox_still_accepts(
        store: &dyn MailboxStore,
    ) {
        assert_eq!(put(store, &id(1), &[0; 49]), PutOutcome::Stored);
        // One byte over the cap of 50 is refused, however much of the node
        // total is free; nothing is deleted to make room.
        assert_eq!(put(store, &id(1), &[1; 2]), PutOutcome::QuotaExceeded);
        // Exactly the cap is accepted, and then nothing more.
        assert_eq!(put(store, &id(1), &[2; 1]), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), &[3; 1]), PutOutcome::QuotaExceeded);
        assert_eq!(store.blob_count(&id(1)).unwrap(), 2);
        // The other mailbox still gets its whole share.
        assert_eq!(put(store, &id(2), &[4; 50]), PutOutcome::Stored);
        assert_eq!(put(store, &id(2), &[5; 1]), PutOutcome::QuotaExceeded);
    }

    /// A blob a mailbox already holds is recognised even when the mailbox is
    /// at its byte cap, as with the blob count (the sender's own retry).
    pub(crate) fn a_retry_is_recognised_at_the_byte_cap(store: &dyn MailboxStore) {
        assert_eq!(put(store, &id(1), &[7; 50]), PutOutcome::Stored);
        assert_eq!(put(store, &id(1), &[7; 50]), PutOutcome::Duplicate);
        assert_eq!(put(store, &id(1), &[8; 1]), PutOutcome::QuotaExceeded);
    }
}

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use pigeon_platform::error_chain::chain_text;

    use super::*;

    #[test]
    fn a_database_failure_names_itself_and_leaves_the_sqlite_error_to_the_source() {
        let error = StoreError::from(rusqlite::Error::InvalidQuery);
        assert_eq!(
            error.to_string(),
            "mailbox store failure: the database failed"
        );
        assert_eq!(
            error.source().unwrap().to_string(),
            rusqlite::Error::InvalidQuery.to_string()
        );
        assert_eq!(
            chain_text(&error),
            format!(
                "mailbox store failure: the database failed: {}",
                rusqlite::Error::InvalidQuery
            )
        );
    }

    #[test]
    fn a_policy_failure_names_itself_and_leaves_the_policy_error_to_the_source() {
        let cause = StoragePolicyError::NotHeld {
            setting: "journal_mode",
            found: "wal".to_owned(),
            expected: "delete",
        };
        let expected = cause.to_string();
        let error = StoreError::from(cause);
        assert_eq!(
            error.to_string(),
            "mailbox store failure: the storage policy was not applied"
        );
        assert_eq!(error.source().unwrap().to_string(), expected);
    }

    #[test]
    fn a_cap_failure_names_itself_and_leaves_the_advice_to_the_source() {
        let cause = mailbox_byte_cap(10, 5, None, 1000).unwrap_err();
        let expected = cause.to_string();
        let error = StoreError::from(cause);
        assert_eq!(
            error.to_string(),
            "mailbox store failure: the mailbox byte cap cannot be met"
        );
        assert_eq!(error.source().unwrap().to_string(), expected);
        assert!(expected.contains("--max-total-bytes"), "{expected}");
    }

    #[test]
    fn a_stand_in_failure_names_itself_and_leaves_the_crypto_error_to_the_source() {
        let cause = MailboxRegistrationError::Internal;
        let expected = cause.to_string();
        let error = StoreError::StandIn(cause);
        assert_eq!(
            error.to_string(),
            "mailbox store failure: cannot make the stand-in record"
        );
        assert_eq!(error.source().unwrap().to_string(), expected);
    }

    #[test]
    fn a_corrupt_database_names_itself_and_leaves_the_fact_to_the_source() {
        let error = StoreError::from(Corruption::VersionLength);
        assert_eq!(error.to_string(), "mailbox store failure: corrupt database");
        assert_eq!(
            error.source().unwrap().to_string(),
            "a stored version is not 8 bytes"
        );
    }

    #[test]
    fn an_unsupported_schema_names_both_numbers_and_has_no_cause() {
        let error = StoreError::UnsupportedSchema {
            found: 2,
            supported: 4,
        };
        assert_eq!(
            error.to_string(),
            "mailbox store failure: unsupported mailbox database schema 2: \
             this node reads schema 4"
        );
        assert!(error.source().is_none());
    }
}
