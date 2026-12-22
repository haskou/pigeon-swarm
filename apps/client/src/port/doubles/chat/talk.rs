// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on a conversation.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    AccountKey, Delivery, HistoryFault, HistoryPosition, HistorySlice, MessageText, PortFuture,
    SendFault, SendOutcome, SendRef, TalkPort,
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
        let answer = self.script.borrow().page.clone();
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

    fn delivery(&self, send: SendRef) -> PortFuture<Option<Delivery>> {
        self.record(ChatCall::Delivery(send));
        let answer = self.script.borrow().delivery;
        Box::pin(std::future::ready(answer))
    }
}
