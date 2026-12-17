// SPDX-License-Identifier: AGPL-3.0-only
//! The registry of the mailboxes, with the close of a notify stream when its
//! registration changes (ADR 0036 rule 8): a higher version that replaces the
//! held record is a rotation, and a removal ends the registration. The stream
//! was authorised by the record that is gone, so it ends with it.
//!
//! One decorator over the registry port. It is the registry of the registration
//! service, the one writer of registrations today, so every change that service
//! makes closes the stream. Any later writer of registrations (a collection of
//! removed mailboxes, for one) must take this decorator and not the raw store,
//! or an accepted stream stays open after its registration is gone. Reads and
//! the counts pass through unchanged.

use std::sync::Arc;

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_proto::mailbox_id::MailboxId;

use super::hub::{NoticeKey, NotifyHub};
use crate::{
    registration::Admission,
    registry::{MailboxRegistry, RegisterOutcome, StoredFloor},
    store::StoreError,
};

/// A [`MailboxRegistry`] that closes the notify stream of a mailbox whose
/// registration it replaces or removes.
pub struct ClosingRegistry {
    inner: Arc<dyn MailboxRegistry>,
    notices: NotifyHub,
}

impl ClosingRegistry {
    /// `inner`, closing streams of `notices`.
    #[must_use]
    pub fn new(inner: Arc<dyn MailboxRegistry>, notices: NotifyHub) -> Self {
        Self { inner, notices }
    }
}

impl MailboxRegistry for ClosingRegistry {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        let outcome = self.inner.register(record, admission)?;
        if outcome == RegisterOutcome::Updated {
            self.notices.close(&NoticeKey::Mailbox(record.mailbox_id()));
        }
        Ok(outcome)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        self.inner.registration(mailbox_id)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        let removed = self.inner.remove(mailbox_id)?;
        if removed {
            self.notices.close(&NoticeKey::Mailbox(*mailbox_id));
        }
        Ok(removed)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        self.inner.floor(mailbox_id)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        self.inner.mailbox_count()
    }
}
