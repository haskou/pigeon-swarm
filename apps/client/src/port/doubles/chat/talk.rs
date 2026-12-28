// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on a conversation.

use std::time::Duration;

use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{
    AccountKey, DeleteUnsentFault, HistoryFault, HistoryPosition, HistorySlice, MessageText,
    PortFuture, RowKey, SendFault, SendOutcome, ShownFault, StoreFault, StoredText, TalkPort, Told,
};

impl ChatDouble {
    /// The answer of a send.
    fn send_answer(&self) -> PortFuture<Result<SendOutcome, SendFault>> {
        let script = self.script.borrow();
        if script.waits == Waits::Sent {
            return self.sent.answer();
        }
        Box::pin(std::future::ready(script.send.clone()))
    }
}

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
        replaces: Option<RowKey>,
    ) -> PortFuture<Result<StoredText, StoreFault>> {
        self.record(ChatCall::Send(account, text.clone(), replaces));
        if let Some(kept) = &self.kept {
            let row = kept.next_row(account);
            let sent = Box::pin(std::future::ready(kept.send(account, &text)));
            return Box::pin(std::future::ready(Ok(StoredText { row, sent })));
        }
        let stored = match self.script.borrow().waits {
            Waits::Storing => self.stored.answer(),
            _ => Box::pin(std::future::ready(self.script.borrow().stored)),
        };
        let sent = self.send_answer();
        Box::pin(async move { stored.await.map(|row| StoredText { row, sent }) })
    }

    fn send_unsent(
        &self,
        account: AccountKey,
        row: RowKey,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.record(ChatCall::SendUnsent(account, row));
        self.send_answer()
    }

    fn send_again(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.record(ChatCall::SendAgain(account, text));
        self.send_answer()
    }

    fn delete_unsent(&self, row: RowKey) -> PortFuture<Result<(), DeleteUnsentFault>> {
        self.record(ChatCall::DeleteUnsent(row));
        let answer = self.script.borrow().delete_unsent;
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
