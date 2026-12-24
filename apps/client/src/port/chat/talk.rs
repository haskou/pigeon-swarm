// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of a conversation.

use std::time::Duration;

use super::{
    AccountKey, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture, RowKey,
    SendFault, SendOutcome, ShownFault, Told,
};

/// What the shell asks of a conversation: its messages, a send, where an own
/// message is, and up to where it was shown.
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

    /// Where the own messages `rows` to the contact `account` are now: what
    /// the runtime holds of each it follows, and a new read of the profile for
    /// any other. No node is asked. A closed account answers for none.
    fn delivery(&self, account: AccountKey, rows: Vec<RowKey>) -> PortFuture<Vec<(RowKey, Told)>>;

    /// Marks the conversation with the contact `account` as shown on this
    /// device up to the message `row` of a page that [`TalkPort::page`] or
    /// [`TalkPort::send`] gave out, that message included. The mark never moves
    /// back. It is written to the profile only: no node is asked, and nobody is
    /// told.
    fn mark_shown(&self, account: AccountKey, row: RowKey) -> PortFuture<Result<(), ShownFault>>;

    /// Answers after `time`.
    fn pause(&self, time: Duration) -> PortFuture<()>;
}
