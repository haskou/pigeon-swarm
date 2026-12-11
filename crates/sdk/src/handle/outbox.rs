// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox through the owned handle: the state of one queued copy, the states of a page
//! of them and the resend of the copies of one contact (ADR 0021 section 2.6.2; ADR 0028 section 2.9).

use std::future::Future;

use super::{Handle, HandleError, ReceiverId, command::Command, wire::Slot};
use crate::{
    AsMessagingTarget, NetworkId,
    identifiers::AccountId,
    messenger::{DeliveryState, MessageId, ResendReport},
};

impl Handle {
    /// Where the copy `id` that a send reported is in its life, or `None` when no such copy is
    /// known (it never existed, or its finished record was pruned). The id names the copy by
    /// itself, so the state stays readable after the key that held the device id was revoked or
    /// replaced. Public data only: a state, never a key, an address or a blob.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] for a store failure.
    pub fn outbox_state(
        &self,
        id: MessageId,
    ) -> impl Future<Output = Result<Option<DeliveryState>, HandleError>> + Send + use<> {
        self.call(|reply| Command::OutboxState {
            id: Slot::new(id),
            reply,
        })
    }

    /// Where each copy of `ids` is in its life, in the order asked: the delivery states of one
    /// history page in one call, each as [`Handle::outbox_state`] gives it, and one batched read
    /// of the profile for the whole page. A record that is not the copy of its message is the
    /// error of that message alone.
    ///
    /// At most 100 ids, the most a history page holds.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the profile cannot read its records, and for
    /// more than 100 ids (nothing is read then).
    pub fn outbox_states(
        &self,
        ids: Vec<MessageId>,
    ) -> impl Future<Output = Result<Vec<Result<Option<DeliveryState>, HandleError>>, HandleError>>
    + Send
    + use<> {
        self.call(|reply| Command::OutboxStates {
            ids: Slot::new(ids),
            reply,
        })
    }

    /// Sends again the copies for `account` that no node took, in the order they were
    /// queued: [`Messenger::resend_queued`]. A front end calls it after a send reported a copy as
    /// queued, and again while the report still counts one. `target` is a
    /// [`ContactCard`](crate::ContactCard) or a [`MessagingTarget`](crate::MessagingTarget).
    ///
    /// [`Messenger::resend_queued`]: crate::Messenger::resend_queued
    pub fn resend_queued<T: AsMessagingTarget + ?Sized>(
        &self,
        receiver: ReceiverId,
        account: &AccountId,
        target: &T,
        network: &NetworkId,
    ) -> impl Future<Output = Result<ResendReport, HandleError>> + Send + use<T> {
        self.call(|reply| Command::ResendQueued {
            receiver: Slot::new(receiver),
            account: Slot::new(*account),
            target: Slot::new(target.messaging_target()),
            network: Slot::new(network.clone()),
            reply,
        })
    }
}
