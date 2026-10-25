// SPDX-License-Identifier: AGPL-3.0-only
//! In-memory [`MailboxStore`] adapter, for tests.

use std::{collections::HashMap, sync::Mutex};

use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_proto::mailbox::MailboxId;

use super::{MailboxStore, ProvenBlob, PutOutcome, StoreError, StoreLimits, lock, within_budget};

/// In-memory store, for tests.
#[derive(Debug)]
pub struct MemoryMailboxStore {
    limits: StoreLimits,
    inner: Mutex<MemoryInner>,
}

#[derive(Debug, Default)]
struct MemoryInner {
    mailboxes: HashMap<MailboxId, Vec<Held>>,
    total_bytes: u64,
}

/// One stored blob with the digest the duplicate check compares and the proof
/// that admitted it.
#[derive(Debug)]
struct Held {
    blob: Vec<u8>,
    digest: BlobDigest,
    /// Kept so the store holds what a replica needs; the memory store is for
    /// tests, which read it back through `MemoryMailboxStore::proof_of`.
    proof: MailboxWriteProof,
}

impl MemoryMailboxStore {
    /// An empty store with the given quota.
    #[must_use]
    pub fn new(limits: StoreLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(MemoryInner::default()),
        }
    }
}

impl MemoryMailboxStore {
    /// The proof stored with the `index`-th blob (oldest first) of a mailbox.
    #[must_use]
    pub fn proof_of(&self, mailbox_id: &MailboxId, index: usize) -> Option<MailboxWriteProof> {
        let inner = lock(&self.inner);
        inner
            .mailboxes
            .get(mailbox_id)
            .and_then(|held| held.get(index))
            .map(|held| held.proof)
    }
}

impl MailboxStore for MemoryMailboxStore {
    fn put(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
    ) -> Result<PutOutcome, StoreError> {
        let mut inner = lock(&self.inner);
        let len = write.blob().len() as u64;
        let held = inner
            .mailboxes
            .get(mailbox_id)
            .map_or(&[][..], Vec::as_slice);
        if held.iter().any(|stored| stored.digest == *write.digest()) {
            return Ok(PutOutcome::Duplicate);
        }
        if held.len() >= self.limits.max_blobs_per_mailbox as usize
            || inner.total_bytes.saturating_add(len) > self.limits.max_total_bytes
        {
            return Ok(PutOutcome::QuotaExceeded);
        }
        inner.mailboxes.entry(*mailbox_id).or_default().push(Held {
            blob: write.blob().to_vec(),
            digest: *write.digest(),
            proof: *write.proof(),
        });
        inner.total_bytes += len;
        Ok(PutOutcome::Stored)
    }

    fn get(
        &self,
        mailbox_id: &MailboxId,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let inner = lock(&self.inner);
        let Some(blobs) = inner.mailboxes.get(mailbox_id) else {
            return Ok(Vec::new());
        };
        let n = within_budget(
            blobs.iter().map(|held| held.blob.len()),
            max_blobs,
            max_bytes,
        );
        Ok(blobs[..n].iter().map(|held| held.blob.clone()).collect())
    }

    fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        let inner = lock(&self.inner);
        Ok(inner.mailboxes.get(mailbox_id).map_or(0, Vec::len) as u64)
    }

    fn check_writable(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{
        LIMITS, contract, duplicates, id, proof_for, quota,
        write_probe_leaves_mailboxes_and_quota_alone,
    };

    #[test]
    fn memory_store_contract() {
        contract(&MemoryMailboxStore::new(LIMITS));
    }

    #[test]
    fn memory_store_quota() {
        quota(&MemoryMailboxStore::new(LIMITS));
    }

    #[test]
    fn memory_store_duplicates() {
        duplicates(&MemoryMailboxStore::new(LIMITS));
    }

    #[test]
    fn memory_store_keeps_the_proof_with_the_blob() {
        let store = MemoryMailboxStore::new(LIMITS);
        let proof = proof_for(&id(1), b"blob");
        store.put(&id(1), &ProvenBlob::new(b"blob", proof)).unwrap();
        assert_eq!(store.proof_of(&id(1), 0), Some(proof));
        assert_eq!(store.proof_of(&id(1), 1), None);
    }

    #[test]
    fn memory_store_write_probe_leaves_mailboxes_and_quota_alone() {
        write_probe_leaves_mailboxes_and_quota_alone(&MemoryMailboxStore::new(LIMITS));
    }
}
