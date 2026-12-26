// SPDX-License-Identifier: AGPL-3.0-only
//! The end-to-end acknowledgement of a delivered text (ADR 0021 section
//! 2.6.2): an acknowledgement-only message, sealed inside the session, that
//! names the id of the copy it acknowledges.
//!
//! - Receive side: the open of a contact's text mints an [`AckDue`], only when
//!   the sender's account is an accepted correspondent. A stranger's message
//!   request gets none while it is not accepted: an acknowledgement would tell
//!   an unknown sender that the address is live and when it was online. Its
//!   text is stored owed, and the settle at its acceptance (below) sends one
//!   acknowledgement for each id once a grant of the sender's mailbox is held.
//!   The receiver hands the token,
//!   after the receive commit and the receive-side R3 of the same blob, to its
//!   class N directory connection ([`AckQueuer`]), which seals the
//!   acknowledgement on the session stored for the sender device and queues it
//!   as a control copy in the same commit. It goes by a `Put` only: with no
//!   grant of that device's mailbox held, nothing is queued. The copy goes to the node the
//!   grant names, whatever target a send or resend names (ADR 0021 section 2.16.1). The receiver
//!   holds the first try back by the jittered first delay of the outbox, so
//!   the moment of a read is not the moment of a `Put`.
//! - An acknowledgement that cannot be queued now stays owed, in the seen
//!   message ids of the sender (`owed_acks.rs`): the token of a text is minted
//!   with its entry in the owed form, and the commit that queues the copy turns
//!   the entry into the shown form. A copy of a text shown before, from an
//!   accepted correspondent, mints one more token for the shown entry, which
//!   becomes owed until that one is queued.
//! - Send side: an acknowledgement read in a message ends only the copy of its
//!   id that awaits its acknowledgement under the session address of the
//!   device the message came from (`Profile::acknowledge_copy`).

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::{
    outbox::{MessageId, state::Admission},
    payload::SizeClass,
    seen_messages::{DuplicateAction, SeenForm, duplicate_action},
};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::seen_messages::Seen;

use super::device_send::{CopyRoute, QueueCopy, Sealed};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    port::DirectoryNode,
    profile::{Profile, devices::grants::send::SendContent},
};

/// The acknowledgement an open of an accepted correspondent's text hands the
/// receiver: the device the open bound and the id of the copy it read; taken
/// out once.
#[derive(Clone)]
pub(crate) struct AckDue {
    sender: RemoteDevice,
    id: MessageId,
    /// The form of the entry of the copy in the seen message ids: owed, or shown (a copy shown
    /// before), and then it is made owed before the acknowledgement is tried.
    entry: SeenForm,
}

impl AckDue {
    /// The acknowledgement of the copy `id` that `sender` sent, `Some` only
    /// for a text (`id` is the id entry every text carries) of an accepted
    /// correspondent's device, whose seen id is written in the owed form.
    pub(in crate::profile) fn minted(
        profile: &Profile,
        sender: &RemoteDevice,
        id: Option<&MessageId>,
    ) -> Option<Self> {
        let id = *id?;
        accepted(profile, sender).then_some(Self::owed(*sender, id))
    }

    /// The acknowledgement of a copy of the text `id` that `sender` sent again,
    /// when the set of seen ids holds `seen` for it: the rule is
    /// `pigeon_core::seen_messages::duplicate_action`.
    pub(in crate::profile) fn again(
        profile: &Profile,
        sender: &RemoteDevice,
        id: Option<&MessageId>,
        seen: &Seen,
    ) -> Option<Self> {
        let id = *id?;
        (duplicate_action(seen.form(), accepted(profile, sender)) == DuplicateAction::ReAcknowledge)
            .then_some(Self {
                sender: *sender,
                id,
                entry: SeenForm::Shown,
            })
    }

    /// The acknowledgement of a copy of a text that was shown before.
    #[cfg(test)]
    pub(crate) const fn shown_again_for_a_test(sender: RemoteDevice, id: MessageId) -> Self {
        Self {
            sender,
            id,
            entry: SeenForm::Shown,
        }
    }

    /// The device the acknowledgement goes to.
    pub(crate) const fn sender(&self) -> &RemoteDevice {
        &self.sender
    }

    /// The acknowledgement an owed entry of `sender` stands for, and what [`AckDue::minted`]
    /// builds.
    pub(in crate::profile) const fn owed(sender: RemoteDevice, id: MessageId) -> Self {
        Self {
            sender,
            id,
            entry: SeenForm::Owed,
        }
    }
}

/// Whether the account of `sender` is an accepted correspondent: a failed read is "no", so a
/// store that fails never acknowledges a stranger.
fn accepted(profile: &Profile, sender: &RemoteDevice) -> bool {
    matches!(
        profile.is_accepted_correspondent(sender.account_id()),
        Ok(true)
    )
}

/// The duty of the class N directory connection of a receiver that seals and
/// queues an [`AckDue`] (`ReceiverDirectory::acks`).
pub(crate) trait AckQueuer {
    /// Seals the acknowledgement of `due` on the stored session of its sender
    /// and queues it for the mailbox in `network` (`Profile::queue_ack`).
    /// Returns the session address of the queued copy, `None` when none was
    /// queued. Nothing fails: an acknowledgement that cannot be queued stays
    /// owed in the seen message ids.
    fn queue_ack<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        due: &'call AckDue,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Option<SessionRecordAddress>> + 'call>>;
}

impl<N: DirectoryNode> AckQueuer for DirectoryClient<N> {
    fn queue_ack<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        due: &'call AckDue,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Option<SessionRecordAddress>> + 'call>> {
        Box::pin(profile.queue_ack(self, account, clock, due, network))
    }
}

impl Profile {
    /// Seals the acknowledgement of `due` on the session stored for its sender
    /// and queues it as a control copy for the mailbox in `network`, in the
    /// commit of the session row; returns the session address of the copy.
    /// When no grant of the sender device's mailbox is held, a count cap of the
    /// outbox is full (for an acknowledgement, the queue at half the total cap)
    /// or the seal fails, nothing is queued and the entry of the copy stays
    /// owed: the entry of a first copy was written owed, the one of a copy shown
    /// before became owed before the caller waited for anything
    /// ([`Profile::keep_ack_owed`]), and the commit that queues the acknowledgement
    /// settles either (ADR 0021 section 2.6.2, "Seen message ids (receiver)").
    pub(in crate::profile) async fn queue_ack<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        clock: &Arc<dyn Clock>,
        due: &AckDue,
        network: &NetworkId,
    ) -> Option<SessionRecordAddress> {
        self.queue_ack_copy(directory, account, clock, due, network)
            .await
    }

    /// The acknowledgement of `due` is not queued yet for the mailbox in `network`: the entry of a
    /// copy shown before becomes owed there, and the entry of a first copy was written owed and
    /// stays so.
    pub(crate) fn keep_ack_owed(&self, due: &AckDue, network: &NetworkId) {
        if due.entry == SeenForm::Shown {
            self.owe_ack(&due.sender, &due.id, network);
        }
    }

    /// The seal and the queue of [`Profile::queue_ack`].
    async fn queue_ack_copy<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        clock: &Arc<dyn Clock>,
        due: &AckDue,
        network: &NetworkId,
    ) -> Option<SessionRecordAddress> {
        let AckDue { sender, id, .. } = due;
        if !matches!(self.held_grant(sender, network), Ok(Some(_))) {
            return None;
        }
        self.check_outbox_room(sender, Admission::Acknowledgement)
            .ok()?;
        let route = CopyRoute::Mailbox {
            network: network.as_bytes().to_vec(),
        };
        let queue = QueueCopy::fresh(route).settling(*sender.account_id(), *id);
        let content = SendContent::ack(*id, network, SizeClass::MailboxPut);
        let sealed = self
            .seal_on_stored_session(
                account,
                directory,
                sender,
                &content,
                Arc::clone(clock),
                Some(&queue),
            )
            .await;
        match sealed {
            Ok(Sealed::Blob(_)) => SessionRecordAddress::of(sender).ok(),
            Ok(Sealed::NoStoredSession) | Err(_) => None,
        }
    }
}
