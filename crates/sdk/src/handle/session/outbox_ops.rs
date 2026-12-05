// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the durable outbox: the state of one queued copy, read from the profile with no
//! await, and the resend of the copies of one contact, which runs on the messenger.

use super::Session;
use crate::{
    ContactCard, NetworkId,
    handle::{command::Reply, interrupts::Care, receivers::ReceiverId, wire::Slot},
    identifiers::{AccountId, DeviceId},
    messenger::{DeliveryState, MessageId, ResendReport},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads where the copy `id` for `device` of `account` is in its life.
    pub(super) fn outbox_state(
        &mut self,
        account: Slot<AccountId>,
        device: Slot<DeviceId>,
        id: Slot<MessageId>,
        reply: Reply<Option<DeliveryState>>,
    ) {
        let (account, device, id) = (account.into_inner(), device.into_inner(), id.into_inner());
        reply.send_sdk(self.messenger.outbox_state(&account, device, &id));
    }

    /// Sends again the queued copies of the contact of `card`: [`Messenger::resend_queued`].
    ///
    /// [`Messenger::resend_queued`]: crate::Messenger::resend_queued
    pub(super) async fn resend_queued(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        account: Slot<AccountId>,
        card: Slot<ContactCard>,
        network: Slot<NetworkId>,
        mut reply: Reply<ResendReport>,
    ) {
        let (messenger, account, card, network) = (
            self.messenger,
            account.into_inner(),
            card.into_inner(),
            network.into_inner(),
        );
        let inbox = match self.receivers.get_mut(receiver.into_inner()) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.resend_queued(inbox, &account, &card, &network),
            )
            .await;
        reply.conclude(driven);
    }
}
