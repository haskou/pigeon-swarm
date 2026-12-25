// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox store of a private network, which tells the health of its set of
//! every failure (ADR 0038 section 2.5). The callers of a store turn some
//! failures into a refusal, so the damage is seen here, at the ports.

use std::sync::Arc;

use pigeon_crypto::{mailbox_registration::MailboxRegistration, mailbox_write_proof::BlobDigest};
use pigeon_proto::mailbox_id::MailboxId;

use super::health::SetHealth;
use crate::{
    mailbox_v1::replay::{ConfirmHorizon, ConfirmState, VerifiedConfirm},
    registry::{Admission, MailboxRegistry, RegisterOutcome, StoredFloor},
    store::{MailboxStore, ProvenBlob, PutOutcome, PutRules, SqliteMailboxStore, StoreError},
};

/// The three ports of one mailbox database, watched.
pub(super) struct WatchedStore {
    inner: Arc<SqliteMailboxStore>,
    health: SetHealth,
}

impl WatchedStore {
    /// `inner`, telling `health` of its failures.
    pub(super) fn new(inner: Arc<SqliteMailboxStore>, health: SetHealth) -> Self {
        Self { inner, health }
    }

    fn watch<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if let Err(error) = &result {
            self.health.note(error);
        }
        result
    }
}

impl MailboxRegistry for WatchedStore {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        self.watch(self.inner.register(record, admission))
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        self.watch(self.inner.registration(mailbox_id))
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        self.watch(self.inner.remove(mailbox_id))
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        self.watch(self.inner.floor(mailbox_id))
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        self.watch(self.inner.mailbox_count())
    }
}

impl MailboxStore for WatchedStore {
    fn put(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
    ) -> Result<PutOutcome, StoreError> {
        self.watch(self.inner.put(mailbox_id, write))
    }

    fn put_under(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
        rules: &PutRules,
    ) -> Result<PutOutcome, StoreError> {
        self.watch(self.inner.put_under(mailbox_id, write, rules))
    }

    fn get(
        &self,
        mailbox_id: &MailboxId,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        self.watch(self.inner.get(mailbox_id, max_blobs, max_bytes))
    }

    fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        self.watch(self.inner.blob_count(mailbox_id))
    }

    fn check_writable(&self) -> Result<(), StoreError> {
        self.watch(self.inner.check_writable())
    }
}

impl ConfirmState for WatchedStore {
    fn floor_ms(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        self.watch(self.inner.floor_ms(mailbox_id))
    }

    fn is_confirmed(
        &self,
        mailbox_id: &MailboxId,
        digest: &BlobDigest,
        horizon: ConfirmHorizon,
    ) -> Result<bool, StoreError> {
        self.watch(self.inner.is_confirmed(mailbox_id, digest, horizon))
    }

    fn apply(&self, confirm: &VerifiedConfirm<'_>) -> Result<(), StoreError> {
        self.watch(self.inner.apply(confirm))
    }
}

#[cfg(test)]
mod tests;
