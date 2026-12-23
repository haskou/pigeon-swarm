// SPDX-License-Identifier: AGPL-3.0-only
//! What the app reads from the store alone: all it has of a device that was
//! removed, and the first read of every account.

use std::rc::Rc;

use super::{
    AccountKey, ChatBackend, ContactPage, ContactsCursor, HistoryFault, HistoryPosition,
    HistorySlice, ListFault, Me, PortFuture,
};

/// Whether message requests are stored on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredRequests {
    /// The list was read and it is empty.
    None,
    /// There are some, or they cannot be counted.
    Perhaps,
}

/// The reads of the profile that [`SessionPort::start`](super::SessionPort::start)
/// gives an account with a node. No call here asks a node.
pub trait StoredPort {
    /// The person who uses this device, or `None` when it cannot be read.
    fn own_person(&self) -> PortFuture<Option<Me>>;

    /// Whether message requests are stored on this device.
    fn stored_requests(&self) -> PortFuture<StoredRequests>;
}

/// The chat backend as the screens of a removed device hold it: its stored
/// chats and the lock, and no other call. Nothing that starts, sends or asks a
/// node can be reached through it.
#[derive(Clone)]
pub struct StoredChats(Rc<dyn ChatBackend>);

impl StoredChats {
    /// The stored chats behind `backend`.
    #[must_use]
    pub fn of(backend: Rc<dyn ChatBackend>) -> Self {
        Self(backend)
    }

    /// As [`StoredPort::own_person`].
    pub fn own_person(&self) -> PortFuture<Option<Me>> {
        self.0.own_person()
    }

    /// As [`StoredPort::stored_requests`].
    pub fn stored_requests(&self) -> PortFuture<StoredRequests> {
        self.0.stored_requests()
    }

    /// As [`ContactsPort::contacts`](super::ContactsPort::contacts).
    pub fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>> {
        self.0.contacts(after, at_least)
    }

    /// As [`TalkPort::page`](super::TalkPort::page).
    pub fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>> {
        self.0.page(account, older)
    }

    /// As [`SessionPort::lock`](super::SessionPort::lock).
    pub fn lock(&self) -> PortFuture<()> {
        self.0.lock()
    }
}
