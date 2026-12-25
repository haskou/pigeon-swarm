// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that name a receiver by id: each looks it up, then calls the one method of
//! [`Messenger`](crate::Messenger) or [`Receiver`](crate::Receiver) it stands for.

use std::time::Duration;

use pigeon_crypto::clock;

use super::Session;
use crate::{
    InboxOutcome, InboxReads, MessagingTarget, NetworkId, Receiver,
    error::{SdkError, TransportError},
    handle::{
        command::Reply,
        delivery::{Handed, Returned, Ticket},
        error::HandleError,
        interrupts::Care,
        message_requests::acceptance_error,
        payload::OutgoingText,
        receivers::ReceiverId,
        wire::Slot,
    },
    linking::ReplyEvent,
    messenger::{AcceptReport, Handout, HistoryRowId, SendReport, check_poll_interval},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Seals `text` for the account of the target. The plaintext is read in place, never copied.
    pub(super) async fn send(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        target: Slot<MessagingTarget>,
        network: Slot<NetworkId>,
        text: Slot<OutgoingText>,
        mut reply: Reply<SendReport>,
    ) {
        let (messenger, target, network, text) = (
            self.messenger,
            target.into_inner(),
            network.into_inner(),
            text.into_inner(),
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
                messenger.send(inbox, &target, &network, text.as_bytes()),
            )
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }

    /// Sends the unsent text of `row` to the account of the target, in the network it was stored
    /// for.
    pub(super) async fn send_unsent(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        target: Slot<MessagingTarget>,
        row: Slot<HistoryRowId>,
        mut reply: Reply<SendReport>,
    ) {
        let (messenger, target, row) = (self.messenger, target.into_inner(), row.into_inner());
        let inbox = match self.receivers.get_mut(receiver.into_inner()) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.send_unsent(inbox, &target, row))
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }

    pub(super) async fn accept(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        target: Slot<MessagingTarget>,
        network: Slot<NetworkId>,
        mut reply: Reply<AcceptReport>,
    ) {
        let (messenger, target, network) =
            (self.messenger, target.into_inner(), network.into_inner());
        let inbox = match self.receivers.get_mut(receiver.into_inner()) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.accept(inbox, &target, &network))
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }

    pub(super) async fn poll(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        mut reply: Reply<Handed>,
    ) {
        let (id, messenger) = (receiver.into_inner(), self.messenger);
        let inbox = match self.receivers.get_mut(id) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        // Boxed: a read is a large future, and the owner thread moves it from call to call.
        let operation = Box::pin(async {
            messenger.dial_missing_directory(inbox).await;
            inbox.poll_handing().await
        });
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        self.hand_over(id, reply, driven);
    }

    pub(super) async fn poll_linking(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        mut reply: Reply<Option<ReplyEvent>>,
    ) {
        let inbox = match self.receivers.get_mut(receiver.into_inner()) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(mode, &mut reply, inbox.poll_linking())
            .await;
        reply.conclude(driven);
    }

    pub(super) async fn receive(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        timeout: Slot<Duration>,
        interval: Slot<Duration>,
        mut reply: Reply<Handed>,
    ) {
        let (id, timeout, interval) = (
            receiver.into_inner(),
            timeout.into_inner(),
            interval.into_inner(),
        );
        let (messenger, timer) = (self.messenger, self.profile.timer());
        let inbox = match self.receivers.get_mut(id) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        // Boxed: a read is a large future, and the owner thread moves it from call to call.
        let operation = Box::pin(async {
            check_poll_interval(interval)?;
            // The dial ends with the wait of the caller, and the read then has its own.
            let dial = messenger.dial_missing_directory(inbox);
            let _ = clock::timeout(timer, timeout, dial).await;
            inbox.receive_handing(timeout, interval).await
        });
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        self.hand_over(id, reply, driven.map(|read| read.map(Some)));
    }

    /// Gives the end of a read to its caller. A read that was cut short (shutdown, a caller that
    /// left) gives what it had already opened instead of `Closed`; an answer that no caller can
    /// take, or that the caller never reads, goes back to the receiver, which keeps the blob
    /// unconfirmed (module `delivery`).
    fn hand_over(
        &mut self,
        id: ReceiverId,
        reply: Reply<Handed>,
        driven: Option<Result<Option<(InboxOutcome, Handout)>, SdkError>>,
    ) {
        let read = match driven {
            Some(read) => read,
            None => match self
                .receivers
                .get_mut(id)
                .ok()
                .and_then(Receiver::take_parked_handing)
            {
                Some(parked) => Ok(Some(parked)),
                None => return reply.send(Err(HandleError::Closed)),
            },
        };
        let answer = read.map_err(HandleError::Sdk).map(|taken| match taken {
            Some((outcome, handout)) => Handed::of(outcome, id, handout),
            None => Handed::nothing(),
        });
        if let Some(Ok(unsent)) = reply.offer(answer)
            && let Some(told) = unsent.returned()
        {
            self.take_back(told);
        }
    }

    /// What a caller's side told the owner about an answer: the blob is confirmable now, or the
    /// outcome is parked again, or the receiver nobody named is closed. A receiver that is gone
    /// takes nothing (ids are never reused).
    pub(super) fn take_back(&mut self, told: Returned) {
        match told {
            Returned::Read(ticket) => {
                let Ticket { receiver, handout } = ticket.into_inner();
                if let Ok(inbox) = self.receivers.get_mut(receiver) {
                    inbox.acknowledge(handout);
                }
            }
            Returned::Unread(ticket, outcome) => {
                let Ticket { receiver, handout } = ticket.into_inner();
                if let Ok(inbox) = self.receivers.get_mut(receiver) {
                    inbox.give_back(handout, outcome.into_inner());
                }
            }
            Returned::Unnamed(receiver) => {
                let _ = self.receivers.close(receiver.into_inner());
            }
            Returned::UnnamedOffer(offer) => self.offers.end_unnamed(offer.into_inner()),
        }
    }

    pub(super) async fn confirm_delivered(
        &mut self,
        mode: Care,
        receiver: Slot<ReceiverId>,
        mut reply: Reply<()>,
    ) {
        let inbox = match self.receivers.get_mut(receiver.into_inner()) {
            Ok(inbox) => inbox,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(mode, &mut reply, inbox.confirm_delivered())
            .await;
        reply.conclude(driven);
    }

    pub(super) fn last_mailbox_error(
        &mut self,
        receiver: Slot<ReceiverId>,
        reply: Reply<Option<TransportError>>,
    ) {
        reply.send(
            self.receivers
                .get(receiver.into_inner())
                .map(|inbox| inbox.last_mailbox_error().cloned()),
        );
    }

    pub(super) fn last_intro_error(
        &mut self,
        receiver: Slot<ReceiverId>,
        reply: Reply<Option<TransportError>>,
    ) {
        reply.send(
            self.receivers
                .get(receiver.into_inner())
                .map(|inbox| inbox.last_intro_error().cloned()),
        );
    }

    pub(super) fn inbox_reads(&mut self, receiver: Slot<ReceiverId>, reply: Reply<InboxReads>) {
        reply.send(
            self.receivers
                .get(receiver.into_inner())
                .map(Receiver::inbox_reads),
        );
    }

    pub(super) fn close_receiver(&mut self, receiver: Slot<ReceiverId>, reply: Reply<()>) {
        reply.send(self.receivers.close(receiver.into_inner()));
    }
}
