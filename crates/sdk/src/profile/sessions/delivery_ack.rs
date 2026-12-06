// SPDX-License-Identifier: AGPL-3.0-only
//! The end-to-end acknowledgement of a delivered text (ADR 0021 section
//! 2.6.2): an acknowledgement-only message, sealed inside the session, that
//! names the id of the copy it acknowledges.
//!
//! - Receive side: the open of a contact's text mints an [`AckDue`], only when
//!   the sender's account is an accepted correspondent. A stranger's message
//!   request gets none: an acknowledgement would tell an unknown sender that
//!   the address is live and when it was online. The receiver hands the token,
//!   after the receive commit and the receive-side R3 of the same blob, to its
//!   class N directory connection ([`AckQueuer`]), which seals the
//!   acknowledgement on the session stored for the sender device and queues it
//!   as a control copy in the same commit. It goes by a `Put` only: with no
//!   grant of that device's mailbox held, nothing is queued. The receiver
//!   holds the first try back by the jittered first delay of the outbox, so
//!   the moment of a read is not the moment of a `Put`.
//! - Send side: an acknowledgement read in a message ends only the copy of its
//!   id that awaits its acknowledgement under the session address of the
//!   device the message came from (`Profile::acknowledge_copy`).

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::{
    outbox::{MessageId, state::Admission},
    payload::SizeClass,
};
use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;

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
pub(crate) struct AckDue {
    sender: RemoteDevice,
    id: MessageId,
}

impl AckDue {
    /// The acknowledgement of the copy `id` that `sender` sent, `Some` only
    /// for a text (`id` is the id entry every text carries) of an accepted
    /// correspondent's device. The one constructor of the token.
    pub(in crate::profile) fn minted(
        profile: &Profile,
        sender: &RemoteDevice,
        id: Option<&MessageId>,
    ) -> Option<Self> {
        let id = *id?;
        matches!(
            profile.is_accepted_correspondent(sender.account_id()),
            Ok(true)
        )
        .then_some(Self {
            sender: *sender,
            id,
        })
    }
}

/// The duty of the class N directory connection of a receiver that seals and
/// queues an [`AckDue`] (`ReceiverDirectory::acks`).
pub(crate) trait AckQueuer {
    /// Seals the acknowledgement of `due` on the stored session of its sender
    /// and queues it for the mailbox in `network` (`Profile::queue_ack`).
    /// Returns the session address of the queued copy, `None` when none was
    /// queued. Nothing fails: an acknowledgement that cannot be queued is
    /// dropped.
    fn queue_ack<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        due: AckDue,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Option<SessionRecordAddress>> + 'call>>;
}

impl<N: DirectoryNode> AckQueuer for DirectoryClient<N> {
    fn queue_ack<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        due: AckDue,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Option<SessionRecordAddress>> + 'call>> {
        Box::pin(profile.queue_ack(self, account, clock, due, network))
    }
}

impl Profile {
    /// Seals the acknowledgement of `due` on the session stored for its sender
    /// and queues it as a control copy for the mailbox in `network`, in the
    /// commit of the session row; returns the session address of the copy.
    /// The acknowledgement is dropped, not kept for later, when no grant of
    /// the sender device's mailbox is held, a count cap of the outbox is full
    /// (for an acknowledgement, the queue at half the total cap) or the seal
    /// fails; the owed acknowledgement is open (ADR 0021 section 2.6.2, "What
    /// stays open", item 1).
    pub(in crate::profile) async fn queue_ack<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        clock: &Arc<dyn Clock>,
        due: AckDue,
        network: &NetworkId,
    ) -> Option<SessionRecordAddress> {
        let AckDue { sender, id } = due;
        if !matches!(self.held_grant(&sender, network), Ok(Some(_))) {
            return None;
        }
        self.check_outbox_room(&sender, Admission::Acknowledgement)
            .ok()?;
        let queue = QueueCopy::fresh(CopyRoute::Mailbox {
            network: network.as_bytes().to_vec(),
        });
        let content = SendContent::ack(id, network, SizeClass::MailboxPut);
        let sealed = self
            .seal_on_stored_session(
                account,
                directory,
                &sender,
                &content,
                Arc::clone(clock),
                Some(&queue),
            )
            .await;
        match sealed {
            Ok(Sealed::Blob(_)) => SessionRecordAddress::of(&sender).ok(),
            Ok(Sealed::NoStoredSession) | Err(_) => None,
        }
    }
}
