// SPDX-License-Identifier: AGPL-3.0-only
//! What a read of a source proves about what may wait there: an acknowledgement in the own mailbox
//! (ADR 0021 section 2.6.2, "The inbox comes first"), with the look that a drain makes and the
//! record of the reads of [`Receiver::poll`], and a first message in either queue (ADR 0014
//! section 2.6.1). The rule is `pigeon_core::outbox::inbox_read`.

use pigeon_core::{
    outbox::inbox_read::{MailboxRead, OwnMailboxes},
    payload::BlobSource,
    time::seconds_of,
};

use super::{Receiver, open::Answer, reads::Reading};
use crate::{
    error::SdkError,
    port::{IntroNode, OwnMailboxNode},
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Fetches the own mailbox once and says what is known of every own mailbox now. It opens,
    /// hands out and confirms nothing, so every blob stays for the next poll. A node that does not
    /// answer is no error: it proves nothing, and [`Receiver::inbox_reads`] says how the read ended.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the networks of the own mailboxes cannot be read.
    pub(in crate::messenger) async fn look_at_own_mailboxes(
        &mut self,
    ) -> Result<OwnMailboxes, SdkError> {
        // Asked anew: an answer from before this look is no proof that no acknowledgement waits.
        let looked = match self.read_mailbox(Reading::Anew).await {
            Ok(answer) => Some(self.record_own_read(&answer)),
            Err(error) => {
                Self::settle(BlobSource::Mailbox, error)?;
                None
            }
        };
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
        let empty_since = self.to_empty_since(BlobSource::Mailbox, answer);
        self.profile
            .record_own_mailbox_read(self.mailbox.network(), empty_since.map(seconds_of));
        self.what_it_shows(BlobSource::Mailbox, answer)
    }

    /// When the read of `source` that gave `answer` began (unix milliseconds), if it left nothing
    /// at the node that this receiver has still to handle.
    pub(super) fn to_empty_since(&self, source: BlobSource, answer: &Answer) -> Option<u64> {
        answer
            .began
            .filter(|_| self.what_it_shows(source, answer).is_to_empty())
    }

    /// What `answer` of `source` shows, by the blobs this receiver has handled of that source.
    fn what_it_shows(&self, source: BlobSource, answer: &Answer) -> MailboxRead {
        let cursor = match source {
            BlobSource::Mailbox => &self.mailbox_cursor,
            BlobSource::IntroQueue => &self.intro_cursor,
        };
        MailboxRead {
            full: answer.full,
            all_handled: answer
                .served
                .iter()
                .all(|entry| cursor.is_handled(&entry.digest)),
        }
    }
}
