// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of a conversation.

use super::{
    AccountKey, Delivery, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture,
    SendFault, SendOutcome, SendRef,
};

/// What the shell asks of a conversation: its messages, a send, and where a
/// send is.
pub trait TalkPort {
    /// One page of the conversation with the contact `account`: the newest
    /// when `older` is `None`, else the messages before `older`.
    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>>;

    /// Sends `text` to the contact `account`.
    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>>;

    /// The delivery state of the send `send` of this run as the runtime
    /// holds it now, or `None` when the runtime does not follow it. It asks
    /// the account library for nothing.
    fn delivery(&self, send: SendRef) -> PortFuture<Option<Delivery>>;
}
