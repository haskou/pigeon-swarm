// SPDX-License-Identifier: AGPL-3.0-only
//! In-memory [`MailboxStore`] adapter, for tests.

use std::{collections::HashMap, sync::Mutex};

use pigeon_proto::mailbox::MailboxId;

use super::{MailboxStore, PutOutcome, StoreError, StoreLimits, lock, within_budget};

/// In-memory store, for tests.
#[derive(Debug)]
pub struct MemoryMailboxStore {
    limits: StoreLimits,
    inner: Mutex<MemoryInner>,
}

#[derive(Debug, Default)]
struct MemoryInner {
    mailboxes: HashMap<MailboxId, Vec<Vec<u8>>>,
    total_bytes: u64,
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

impl MailboxStore for MemoryMailboxStore {
    fn put(&self, mailbox_id: &MailboxId, blob: &[u8]) -> Result<PutOutcome, StoreError> {
        let mut inner = lock(&self.inner);
        let len = blob.len() as u64;
        let count = inner.mailboxes.get(mailbox_id).map_or(0, Vec::len);
        if count >= self.limits.max_blobs_per_mailbox as usize
            || inner.total_bytes.saturating_add(len) > self.limits.max_total_bytes
        {
            return Ok(PutOutcome::QuotaExceeded);
        }
        inner
            .mailboxes
            .entry(*mailbox_id)
            .or_default()
            .push(blob.to_vec());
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
        let n = within_budget(blobs.iter().map(Vec::len), max_blobs, max_bytes);
        Ok(blobs[..n].to_vec())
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
        LIMITS, contract, quota, write_probe_leaves_mailboxes_and_quota_alone,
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
    fn memory_store_write_probe_leaves_mailboxes_and_quota_alone() {
        write_probe_leaves_mailboxes_and_quota_alone(&MemoryMailboxStore::new(LIMITS));
    }
}
