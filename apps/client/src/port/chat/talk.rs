// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of a conversation.

use super::{
    AccountKey, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture, RowKey,
    SendFault, SendOutcome, Told,
};

/// What the shell asks of a conversation: its messages, a send, and where
/// an own message is.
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
}
