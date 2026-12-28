// SPDX-License-Identifier: AGPL-3.0-only
//! What the app reads from the store alone: all it has of a device that was
//! removed, and the first read of every account; and the one thing a removed
//! device can still do, the deletion of its own data.

use std::rc::Rc;
use std::sync::Arc;

use super::{
    AccountKey, ChatBackend, ChatPage, ContactPage, ContactsCursor, HistoryFault, HistoryPosition,
    HistorySlice, KnownNames, ListFault, Me, PortFuture,
};
use crate::port::deletion::DeletionFault;
use crate::secret::SecretText;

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

    /// Every name this device compares, after one read of all contacts. A read
    /// that fails is no fault: the answer says that the names are not whole.
    /// Later changes come as [`ChatEvent::NamesChanged`](super::ChatEvent).
    fn known_names(&self) -> PortFuture<Arc<KnownNames>>;

    /// Whether message requests are stored on this device.
    fn stored_requests(&self) -> PortFuture<StoredRequests>;

    /// Deletes the profile of this device, once `password` was confirmed. Only
    /// the account of a removed device is deleted: any other is refused and
    /// stays open. A deletion that started runs to its end, also when nobody
    /// waits for the answer any more.
    ///
    /// # Errors
    /// [`DeletionFault`], which says whether the account is still open.
    fn delete_profile(&self, password: SecretText) -> PortFuture<Result<(), DeletionFault>>;
}

/// The chat backend as the screens of a removed device hold it: its stored
/// chats, the lock and the deletion of its data, and no other call. Nothing that
/// starts, sends or asks a node can be reached through it.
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

    /// As [`StoredPort::known_names`].
    pub fn known_names(&self) -> PortFuture<Arc<KnownNames>> {
        self.0.known_names()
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

    /// As [`ContactsPort::chats`](super::ContactsPort::chats).
    pub fn chats(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ChatPage, ListFault>> {
        self.0.chats(after, at_least)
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

    /// As [`StoredPort::delete_profile`].
    pub fn delete_profile(&self, password: SecretText) -> PortFuture<Result<(), DeletionFault>> {
        self.0.delete_profile(password)
    }
}
