// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): before a drain ends or seals again a copy that
//! waits for its acknowledgement, it looks whether the acknowledgement may wait in the own
//! mailbox. The look is made at that moment and never remembered from an earlier poll: an
//! acknowledgement can land after any poll, for example while the device slept.

use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_crypto::{account::AccountId, session::record::SessionRecordAddress};

use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, NodeConnector},
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// What is known of the own mailboxes for the copies of `peer`: the own mailbox of `inbox` is
    /// fetched once when a copy of an active holder is due, and no node is asked otherwise.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read its records. A node that does not answer
    /// is no error.
    pub(super) async fn look_when_due(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        peer: &AccountId,
    ) -> Result<OwnMailboxes, SdkError> {
        if self.awaits_a_due_copy(peer)? {
            inbox.look_at_own_mailboxes().await
        } else {
            Ok(OwnMailboxes::unread())
        }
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
