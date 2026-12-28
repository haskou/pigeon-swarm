// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls of an account with no node.

use std::sync::Arc;

use super::names::names_of;
use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{KnownNames, Me, PortFuture, StoredPort, StoredRequests};
use crate::port::deletion::DeletionFault;
use crate::secret::SecretText;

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

    fn known_names(&self) -> PortFuture<Arc<KnownNames>> {
        self.record(ChatCall::KnownNames);
        let script = self.script.borrow();
        let names = script.names.clone().unwrap_or_else(|| {
            // Those of the lists it answers with, so every row has a known name.
            let started = script.start.as_ref().ok();
            let contacts = [
                script.contacts.as_ref().ok(),
                started.map(|report| &report.contacts),
            ];
            let chats = [
                script.chats.as_ref().ok(),
                started.and_then(|report| report.chats.as_deref().ok()),
            ];
            let contacts = contacts.into_iter().flatten().flat_map(|page| &page.rows);
            let chats = chats.into_iter().flatten().flat_map(|page| &page.rows);
            names_of(contacts.chain(chats.map(|row| &row.contact)))
        });
        Box::pin(std::future::ready(names))
    }

    fn stored_requests(&self) -> PortFuture<StoredRequests> {
        self.record(ChatCall::StoredRequests);
        let answer = self.script.borrow().stored_requests;
        Box::pin(std::future::ready(answer))
    }

    fn delete_profile(&self, password: SecretText) -> PortFuture<Result<(), DeletionFault>> {
        self.record(ChatCall::DeleteProfile);
        self.confirmed.borrow_mut().push(password);
        let script = self.script.borrow();
        if script.waits == Waits::Deletion {
            return self.deleted.answer();
        }
        Box::pin(std::future::ready(script.deletion))
    }
}
