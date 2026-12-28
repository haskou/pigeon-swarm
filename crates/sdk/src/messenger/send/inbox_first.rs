// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): before a drain ends or seals again a copy that
//! waits for its acknowledgement, or sends or ends a queued copy that was sealed again, it
//! looks whether the acknowledgement may wait in the own mailbox. The look is made at that moment
//! and never remembered from an earlier poll: an acknowledgement can land after any poll, for
//! example while the device slept. Only a copy of the drained network causes one: a copy of another
//! network must cause no request here, and the recorded reads of its own mailbox decide it.

use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_crypto::{account::AccountId, session::record::SessionRecordAddress};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::ExpiredCopies;

use super::report::ResendReport;
use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, NodeConnector},
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// What is known of the own mailboxes for the drain of `network` for `peer`: the own mailbox of
    /// `inbox`, the receiver of that network, is fetched once when a copy of the network for an
    /// active holder is due or a queued one waits for the inbox (`queued_waits`), and no node is
    /// asked otherwise.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read its records. A node that does not answer
    /// is no error.
    pub(super) async fn look_when_due(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        peer: &AccountId,
        network: &NetworkId,
        queued_waits: bool,
    ) -> Result<OwnMailboxes, SdkError> {
        if queued_waits || self.awaits_a_due_copy(peer, network)? {
            inbox.look_at_own_mailboxes().await
        } else {
            self.profile.own_mailboxes(network, None)
        }
    }

    /// Decides the queued copies of `peer` that were sealed again by what the look showed
    /// (`mailboxes`): ends the ones past their age limit, and counts in `report` the ones that
    /// ended and the ones that still wait, those of another network that are past the limit too.
    /// `aged` is what was known before the look; returns what is known after it, with the copies
    /// that may be sent now.
    pub(super) fn end_aged_after_look(
        &self,
        peer: &AccountId,
        aged: ExpiredCopies,
        mailboxes: &OwnMailboxes,
        report: &mut ResendReport,
    ) -> Result<ExpiredCopies, SdkError> {
        let aged = if aged.waiting_for_inbox == 0 {
            aged
        } else {
            let looked = self.profile.expire_queued_for_account(peer, mailboxes)?;
            report.failed += looked.ended;
            looked
        };
        report.waiting_for_inbox += aged.waiting_for_inbox + aged.waiting_elsewhere;
        Ok(aged)
    }

    /// Whether the wait of a copy of `network` that a node took for an active holder of the stored
    /// contact `peer` is over.
    fn awaits_a_due_copy(&self, peer: &AccountId, network: &NetworkId) -> Result<bool, SdkError> {
        let Some(contact) = self.profile.contact_crypto(peer)? else {
            return Ok(false);
        };
        let now = self.profile.outbox_now()?;
        for device in contact.active_holders() {
            let address = SessionRecordAddress::of(&device)?;
            if self.profile.holds_due_copy(&address, network, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
