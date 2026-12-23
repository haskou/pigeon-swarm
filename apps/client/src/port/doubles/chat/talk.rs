// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on a conversation.

use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{
    AccountKey, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture, RowKey,
    SendFault, SendOutcome, TalkPort, Told,
};

impl TalkPort for ChatDouble {
    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>> {
        self.record(ChatCall::Page(account, older));
        if let Some(kept) = &self.kept {
            return Box::pin(std::future::ready(Ok(kept.page(account))));
        }
        let script = self.script.borrow();
        if script.waits == Waits::Page {
            return Box::pin(std::future::pending());
        }
        let answer = script.page.clone();
        Box::pin(std::future::ready(answer))
    }

    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.record(ChatCall::Send(account, text.clone()));
        if let Some(kept) = &self.kept {
            return Box::pin(std::future::ready(kept.send(account, &text)));
        }
        let answer = self.script.borrow().send.clone();
        Box::pin(std::future::ready(answer))
    }

    fn delivery(&self, account: AccountKey, rows: Vec<RowKey>) -> PortFuture<Vec<(RowKey, Told)>> {
        self.record(ChatCall::Delivery(account, rows));
        let answer = self.script.borrow().delivery.clone();
        Box::pin(std::future::ready(answer))
    }
}
