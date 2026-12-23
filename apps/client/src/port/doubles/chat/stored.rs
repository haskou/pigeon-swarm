// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the reads of an account with no node.

use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{Me, PortFuture, StoredPort, StoredRequests};

impl StoredPort for ChatDouble {
    fn own_person(&self) -> PortFuture<Option<Me>> {
        self.record(ChatCall::OwnPerson);
        let script = self.script.borrow();
        if script.waits == Waits::Stored {
            return Box::pin(std::future::pending());
        }
        let answer = script.person.clone();
        Box::pin(std::future::ready(answer))
    }

    fn stored_requests(&self) -> PortFuture<StoredRequests> {
        self.record(ChatCall::StoredRequests);
        let answer = self.script.borrow().stored_requests;
        Box::pin(std::future::ready(answer))
    }
}
