// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the durable outbox: the state of one queued copy and the states of a page of
//! them, read from the profile with no await, and the resend of the copies of one contact, which runs on the messenger.

use super::Session;
use crate::{
    MessagingTarget, NetworkId,
    handle::{
        ContactListPageSize, ToSendCursor, ToSendPage, command::Reply, error::HandleError,
        interrupts::Care, receivers::ReceiverId, wire::Slot,
    },
    identifiers::AccountId,
    messenger::{DeliveryState, HistoryRowId, MessageId, ResendReport, RowDelivery},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads where the copy `id` is in its life.
    pub(super) fn outbox_state(
        &mut self,
        id: Slot<MessageId>,
        reply: Reply<Option<DeliveryState>>,
    ) {
        reply.send_sdk(self.messenger.outbox_state(&id.into_inner()));
    }

    /// Reads where each copy of `ids` is in its life, in one batch: the messages of a history
    /// page.
    pub(super) fn outbox_states(
        &mut self,
        ids: Slot<Vec<MessageId>>,
        reply: Reply<Vec<Result<Option<DeliveryState>, HandleError>>>,
    ) {
        reply.send_sdk(
            self.messenger
                .outbox_states(&ids.into_inner())
                .map(|states| {
                    states
                        .into_iter()
                        .map(|state| state.map_err(HandleError::Sdk))
                        .collect()
                }),
        );
    }

    /// Reads where the copies of the messages `ids` name are, in one batch: the messages of a
    /// history page, by the id of their row.
    pub(super) fn delivery_of_rows(
        &mut self,
        ids: Slot<Vec<HistoryRowId>>,
        reply: Reply<Vec<Result<RowDelivery, HandleError>>>,
    ) {
        reply.send_sdk(
            self.messenger
                .delivery_of_rows(&ids.into_inner())
                .map(|answers| {
                    answers
                        .into_iter()
                        .map(|answer| answer.map_err(HandleError::Sdk))
                        .collect()
                }),
        );
    }

    /// Reads the contacts that have something to send and gives the page that `cursor` and
    /// `size` name, or refuses a cursor that was made at another order of the list.
    pub(super) fn contacts_to_send(
        &mut self,
        cursor: Slot<Option<ToSendCursor>>,
        size: Slot<ContactListPageSize>,
        reply: Reply<ToSendPage>,
    ) {
        let (cursor, size) = (cursor.into_inner(), size.into_inner());
        let page = self
            .messenger
            .contacts_to_send()
            .map_err(HandleError::Sdk)
            .and_then(|listed| ToSendPage::of(listed, cursor, size, &mut self.to_send));
        reply.send(page);
    }

    /// Sends again the queued copies of the contact of `target`: [`Messenger::resend_queued`].
    ///
    /// [`Messenger::resend_queued`]: crate::Messenger::resend_queued
    pub(super) async fn resend_queued(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        account: Slot<AccountId>,
        target: Slot<MessagingTarget>,
        network: Slot<NetworkId>,
        mut reply: Reply<ResendReport>,
    ) {
        let (messenger, account, target, network) = (
            self.messenger,
            account.into_inner(),
            target.into_inner(),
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
                messenger.resend_queued(inbox, &account, &target, &network),
            )
            .await;
        reply.conclude(driven);
    }
}
