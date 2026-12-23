// SPDX-License-Identifier: AGPL-3.0-only
//! What a read of the own mailbox proves about an acknowledgement that may wait there (ADR 0021
//! section 2.6.2, "The inbox comes first"): the look that a drain makes, and the record of the
//! reads of [`Receiver::poll`]. The rule is `pigeon_core::outbox::inbox_read`.

use pigeon_core::{
    outbox::inbox_read::{MailboxRead, OwnMailboxes},
    payload::BlobSource,
};

use super::{Receiver, open::Answer};
use crate::{
    error::SdkError,
    port::{IntroNode, OwnMailboxNode},
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Fetches the own mailbox once and says what is known of every own mailbox now. It opens,
    /// hands out and confirms nothing, so every blob stays for the next poll. A node that does not
    /// answer is no error: it proves nothing, and the failure is kept in
    /// [`Receiver::last_mailbox_error`].
    ///
    /// # Errors
    /// [`SdkError::Store`] when the networks of the own mailboxes cannot be read.
    pub(in crate::messenger) async fn look_at_own_mailboxes(
        &mut self,
    ) -> Result<OwnMailboxes, SdkError> {
        let (looked, read) = match self.read(BlobSource::Mailbox).await {
            Ok(answer) => (Some(self.record_own_read(&answer)), Ok(None)),
            Err(error) => (None, Err(error)),
        };
        self.settle(BlobSource::Mailbox, read)?;
        Ok(OwnMailboxes {
            looked,
            others: self
                .profile
                .other_own_mailbox_reads(self.mailbox.network())?,
        })
    }

    /// What `answer`, an answer of the own mailbox, shows now, recorded in the profile for the
    /// drains of the other networks.
    pub(super) fn record_own_read(&self, answer: &Answer) -> MailboxRead {
        let read = MailboxRead {
            full: answer.full,
            all_handled: answer
                .served
                .iter()
                .all(|entry| self.mailbox_cursor.is_handled(&entry.digest)),
        };
        let empty_since = answer.began.filter(|_| read.is_to_empty());
        self.profile
            .record_own_mailbox_read(self.mailbox.network(), empty_since);
        read
    }
}
