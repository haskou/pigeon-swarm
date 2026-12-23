// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): before a drain ends or seals again a copy that
//! waits for its acknowledgement, or sends or ends a queued copy that was sealed again, it
//! looks whether the acknowledgement may wait in the own mailbox. The look is made at that moment
//! and never remembered from an earlier poll: an acknowledgement can land after any poll, for
//! example while the device slept.

use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_crypto::{account::AccountId, session::record::SessionRecordAddress};
use pigeon_store::outbox::ExpiredCopies;

use super::report::ResendReport;
use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, NodeConnector},
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// What is known of the own mailboxes for the copies of `peer`: the own mailbox of `inbox` is
    /// fetched once when a copy of an active holder is due or a queued copy waits for the inbox
    /// (`queued_waits`), and no node is asked otherwise.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read its records. A node that does not answer
    /// is no error.
    pub(super) async fn look_when_due(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        peer: &AccountId,
        queued_waits: bool,
    ) -> Result<OwnMailboxes, SdkError> {
        if queued_waits || self.awaits_a_due_copy(peer)? {
            inbox.look_at_own_mailboxes().await
        } else {
            Ok(OwnMailboxes::unread())
        }
    }

    /// Decides the queued copies of `peer` that were sealed again by what the look showed
    /// (`mailboxes`): ends the ones past their age limit, and counts in `report` the ones that
    /// ended and the ones that still wait. `aged` is what was known before the look; returns what
    /// is known after it, with the copies that may be sent now.
    pub(super) fn end_aged_after_look(
        &self,
        peer: &AccountId,
        aged: ExpiredCopies,
        mailboxes: &OwnMailboxes,
        report: &mut ResendReport,
    ) -> Result<ExpiredCopies, SdkError> {
        if aged.waiting_for_inbox == 0 {
            return Ok(aged);
        }
        let aged = self.profile.expire_queued_for_account(peer, mailboxes)?;
        report.failed += aged.ended;
        report.waiting_for_inbox += aged.waiting_for_inbox;
        Ok(aged)
    }

    /// Whether the wait of a copy that a node took for an active holder of the stored contact
    /// `peer` is over.
    fn awaits_a_due_copy(&self, peer: &AccountId) -> Result<bool, SdkError> {
        let Some(contact) = self.profile.contact_crypto(peer)? else {
            return Ok(false);
        };
        let settings = self.profile.outbox_settings();
        let now = self.profile.outbox_now()?;
        for device in contact.active_holders() {
            let address = SessionRecordAddress::of(&device)?;
            let awaiting = self.profile.awaiting_copies(&address)?;
            if awaiting
                .iter()
                .any(|copy| settings.is_reseal_due(copy.sent_at(), now))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
