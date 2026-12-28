// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox through the owned handle: the state of one queued copy, the states of a page
//! of them and the resend of the copies of one contact (ADR 0021 section 2.6.2; ADR 0028 section 2.9).

mod to_send;

use std::future::Future;

pub use self::to_send::{ToSendCursor, ToSendPage, ToSendRow};
use super::{
    ContactListPageSize, Handle, HandleError, ReceiverId, command::Command, local_read::LocalRead,
    wire::Slot,
};
use crate::{
    AsMessagingTarget, NetworkId,
    identifiers::AccountId,
    messenger::{DeliveryState, HistoryRowId, MessageId, ResendReport, RowDelivery},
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
        self.read(|reply| LocalRead::OutboxState {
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
        self.read(|reply| LocalRead::OutboxStates {
            ids: Slot::new(ids),
            reply,
        })
    }

    /// Where the copies of each message of `ids` are, in the order asked: the delivery of one
    /// history page in one call, read by the id every own row of the page carries
    /// ([`HistoryMessage::id`](crate::handle::HistoryMessage::id)) and by no copy id, so a message
    /// of an earlier run is read after a reopen too. Each answer lists the devices a copy was
    /// committed for and the number of devices the send reaches ([`RowDelivery`]), so a device that
    /// could not be sealed shows as a missing entry. An id that names no own row, whose row was
    /// deleted or pruned, or that is the id of a received row, is [`RowDelivery::Unknown`], and
    /// never the state of a message that took the place of a deleted one. The profile alone is
    /// read, in one batch for the whole call; no node is asked.
    ///
    /// At most 100 ids, the most a history page holds. The error of one id is its own.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the profile cannot read its records, and for
    /// more than 100 ids (nothing is read then).
    pub fn delivery_of_rows(
        &self,
        ids: Vec<HistoryRowId>,
    ) -> impl Future<Output = Result<Vec<Result<RowDelivery, HandleError>>, HandleError>> + Send + use<>
    {
        self.read(|reply| LocalRead::DeliveryOfRows {
            ids: Slot::new(ids),
            reply,
        })
    }

    /// One page of the contacts that still have something to send: at most `size` contacts from
    /// `cursor` on, or from the first one, by ascending account bytes. A contact is listed while
    /// it has queued copies, kept texts or copies that await their acknowledgement, each of which
    /// [`ToSendRow::kinds`] says; a front end that restarted calls
    /// [`Handle::resend_queued`] for each of them. Whether an awaiting copy is due again is the
    /// rule of the resend. It reads the names of the outbox and one contact row of each account that
    /// holds a name: no outbox value is read and no node is asked.
    ///
    /// A cursor holds as long as the list does. When the list changed since the page that gave
    /// it (a contact has nothing left, a copy was queued), or another handle gave it, the call is
    /// refused with [`HandleError::ToSendChanged`] and gives no row: read from the first page
    /// again.
    ///
    /// # Errors
    /// The future gives [`HandleError::ToSendChanged`] for a stale cursor and
    /// [`HandleError::Sdk`] when the database fails.
    pub fn contacts_to_send(
        &self,
        cursor: Option<ToSendCursor>,
        size: ContactListPageSize,
    ) -> impl Future<Output = Result<ToSendPage, HandleError>> + Send + use<> {
        self.call(|reply| Command::ContactsToSend {
            cursor: Slot::new(cursor),
            size: Slot::new(size),
            reply,
        })
    }

    /// Sends again the copies for `account` that no node took, in the order they were queued:
    /// [`Messenger::resend_queued`]. A front end calls it after a send reported a copy as queued.
    /// It is of one network, the one that `receiver` reads: what was sent in another network stays,
    /// and goes out in a resend of that one. The report says what is left after the run, read from
    /// the stored rows ([`ResendReport::to_send`], [`ResendReport::awaiting_ack`]) and when to call
    /// again ([`ResendReport::next_attempt`]); the counts of the run alone are zero while an
    /// address waits, so a front end clears a contact only when [`ResendReport::nothing_left`].
    /// While [`ResendReport::waiting_for_inbox`] is above zero, read the inbox of every network of
    /// the profile until it gives nothing, then resend again at once; if that resend still counts
    /// copies, or the inbox cannot be read, wait as after a failed send before the next try.
    /// `target` is a [`ContactCard`](crate::ContactCard) or a
    /// [`MessagingTarget`](crate::MessagingTarget).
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
