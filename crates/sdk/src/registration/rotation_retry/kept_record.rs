// SPDX-License-Identifier: AGPL-3.0-only
//! The record a retry sends again, and the registration that sends once with it
//! (the inbox of an open whose rotation is pending).

use std::convert::Infallible;

use pigeon_crypto::{
    mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWritePublicKey,
};
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{super::Resend, RotationRegisterRetry};
use crate::{error::SdkError, port::OwnMailboxNode};

/// Whether `record` is the registration of the mailbox `mailbox_id` at
/// `version` with the write key `write_public_key`: the three things a kept
/// record must still be for before it is sent again.
pub(super) fn registers(
    record: &MailboxRegistration,
    mailbox_id: MailboxId,
    version: u64,
    write_public_key: &MailboxWritePublicKey,
) -> bool {
    record.version() == version
        && record.mailbox_id() == mailbox_id
        && record.write_public_key() == write_public_key
}

/// The [`Resend`] of a registration that sends once and gives up at the first
/// failure, as `Once` does, with the record the retry kept for the version. A
/// record it signs itself while the mailbox waits is the one the retry sends next.
pub(super) struct KeptRecord<'a> {
    pub(super) retry: &'a RotationRegisterRetry,
}

impl<N: OwnMailboxNode> Resend<N> for KeptRecord<'_> {
    type Stop = Infallible;

    fn stop_before_send(&mut self) -> Option<Infallible> {
        None
    }

    fn signed(&mut self, mailbox: &OwnMailbox) -> Result<MailboxRegistration, SdkError> {
        let record = self.retry.record_for(mailbox)?;
        self.retry.keep_for_the_next_send(mailbox.network(), record);
        Ok(record)
    }

    fn after_failure(
        &mut self,
        _node: &mut N,
        error: SdkError,
    ) -> impl Future<Output = Result<Option<Infallible>, SdkError>> {
        std::future::ready(Err(error))
    }
}
