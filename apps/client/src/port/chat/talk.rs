// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of a conversation.

use std::time::Duration;

use super::{
    AccountKey, DeleteUnsentFault, HistoryFault, HistoryPosition, HistorySlice, MessageText,
    PortFuture, RowKey, SendFault, SendOutcome, ShownFault, StoreFault, StoredText, Told,
};

/// What the shell asks of a conversation: its messages, a send, where an own
/// message is, and up to where it was shown.
pub trait TalkPort {
    /// One page of the conversation with the contact `account`: the newest
    /// when `older` is `None`, with the messages that were not sent, else the
    /// messages before `older`.
    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>>;

    /// Writes `text`, which the person sends to the contact `account`, to the
    /// profile, and sends it after that as [`TalkPort::send_unsent`] does. The answer
    /// comes once the text is there and waits for no node. The text of `replaces`, a
    /// message that was not sent, goes in the same step.
    ///
    /// # Errors
    /// [`StoreFault`]: the text is not in the profile and nothing is sent.
    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
        replaces: Option<RowKey>,
    ) -> PortFuture<Result<StoredText, StoreFault>>;

    /// Sends the text of `row`, a message to the contact `account` that was not
    /// sent. While the own node was not reached since the start, the text becomes a
    /// message that waits instead, and the runtime sends it by itself once the node
    /// is back.
    fn send_unsent(
        &self,
        account: AccountKey,
        row: RowKey,
    ) -> PortFuture<Result<SendOutcome, SendFault>>;

    /// Sends `text`, the one of a message of the history that no device is known
    /// to have, to the contact `account` as a new message. The text is in the
    /// history already, so nothing is written before the send, and nothing waits
    /// while the own node was not reached.
    fn send_again(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>>;

    /// Deletes the text of `row`, a message that was not sent. No node is asked.
    ///
    /// # Errors
    /// [`DeleteUnsentFault`], which says whether the text is still there.
    fn delete_unsent(&self, row: RowKey) -> PortFuture<Result<(), DeleteUnsentFault>>;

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
