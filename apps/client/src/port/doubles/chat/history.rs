// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the room the history takes.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{AccountKey, HistoryPort, PortFuture};
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};

impl HistoryPort for ChatDouble {
    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>> {
        self.record(ChatCall::DeleteHistory(account));
        if let Some(kept) = &self.kept {
            kept.forget(account);
            return Box::pin(std::future::ready(Ok(())));
        }
        let answer = self.script.borrow().delete;
        Box::pin(std::future::ready(answer))
    }

    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>> {
        self.record(ChatCall::HistorySpace);
        if let Some(kept) = &self.kept {
            return Box::pin(std::future::ready(Ok(kept.space())));
        }
        let answer = self.script.borrow().space;
        Box::pin(std::future::ready(answer))
    }

    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>> {
        self.record(ChatCall::SetKeep(keep));
        let answer = self.script.borrow().keep;
        Box::pin(std::future::ready(answer))
    }
}
