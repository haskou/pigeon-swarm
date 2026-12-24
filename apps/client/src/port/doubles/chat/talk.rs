// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on a conversation.

use std::time::Duration;

use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{
    AccountKey, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture, RowKey,
    SendFault, SendOutcome, ShownFault, TalkPort, Told,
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

    fn mark_shown(&self, account: AccountKey, row: RowKey) -> PortFuture<Result<(), ShownFault>> {
        self.record(ChatCall::MarkShown(account, row));
        let script = self.script.borrow();
        if script.waits == Waits::Shown {
            return self.marked.answer();
        }
        Box::pin(std::future::ready(script.shown))
    }

    fn pause(&self, time: Duration) -> PortFuture<()> {
        self.record(ChatCall::Pause(time));
        self.paused.answer()
    }
}
