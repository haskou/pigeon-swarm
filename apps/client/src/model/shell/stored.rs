// SPDX-License-Identifier: AGPL-3.0-only
//! What this device keeps, read before the node is asked: the person, the
//! contacts, the chats and the message requests. So an app that opens while its
//! node is away shows them.
//!
//! The shell says that there is nothing ("No chats yet", the quiet home, "You"
//! in the place of a name) only once the store said so: [`Stored::Read`], and
//! no list with a fault.

use std::sync::Arc;

use super::{Chats, Contacts, Link, Requests, Shell, ShellEffect, requests};
use crate::port::chat::{ChatPage, ContactPage, KnownNames, ListFault, Me, RequestList};

/// What this device keeps, as the store gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The person, or `None` when it cannot be read.
    pub me: Option<Me>,
    /// The names that are compared.
    pub names: Arc<KnownNames>,
    /// The contacts, from the first page.
    pub contacts: Result<ContactPage, ListFault>,
    /// The chats, from the first page.
    pub chats: Result<ChatPage, ListFault>,
    /// The message requests.
    pub requests: Result<RequestList, ListFault>,
}

/// Whether what this device keeps was read: the lists, or the messages of a
/// chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// Not yet: nothing is known to be missing.
    Reading,
    /// Read, once at least.
    Read,
}

impl Shell {
    /// Whether the store said which contacts and chats there are, so an empty
    /// list means that there is none.
    #[must_use]
    pub const fn lists_known(&self) -> bool {
        matches!(self.stored, Stored::Read)
            && self.contacts.fault.is_none()
            && self.chats.fault.is_none()
    }

    /// This shell with the first page `contacts` and `chats` of both lists, as a
    /// report gives them.
    ///
    /// Only a shell that read no list yet takes them. A list read or changed
    /// since the report was asked for is newer, so the report never replaces it:
    /// the lists are read again when the report shows something else, or when a
    /// list has a fault.
    pub(super) fn with_report(
        mut self,
        contacts: Result<ContactPage, ListFault>,
        chats: Result<ChatPage, ListFault>,
    ) -> (Self, ShellEffect) {
        if self.takes_a_report() {
            return (self.with_first_pages(contacts, chats), ShellEffect::None);
        }
        self.stored = Stored::Read;
        if self.lists_known() && self.shows(contacts.as_ref().ok(), chats.as_ref().ok()) {
            return (self, ShellEffect::None);
        }
        self.reloading()
    }

    /// Whether no list was read, asked for or changed yet.
    fn takes_a_report(&self) -> bool {
        self.stored == Stored::Reading
            && self.contacts == Contacts::empty()
            && self.chats == Chats::empty()
    }

    /// This shell, which has no list yet, with these.
    fn with_first_pages(
        mut self,
        contacts: Result<ContactPage, ListFault>,
        chats: Result<ChatPage, ListFault>,
    ) -> Self {
        self.stored = Stored::Read;
        self.contacts = match contacts {
            Ok(page) => Contacts::replaced(page, &[]),
            Err(fault) => self.contacts.failed(fault),
        };
        self.chats = Chats::opened(chats);
        self
    }

    /// Whether the rows shown are those of the pages `contacts` and `chats`.
    fn shows(&self, contacts: Option<&ContactPage>, chats: Option<&ChatPage>) -> bool {
        contacts.is_some_and(|page| page.rows == self.contacts.rows)
            && chats.is_some_and(|page| {
                page.rows == self.chats.rows && page.unsent == self.chats.unsent
            })
    }
}

/// What the store gave. The account opens on its node next, unless it is open:
/// a list read since is newer than this answer and stays as it is. The message
/// requests follow the rule of [`Shell::with_report`].
pub(super) fn read(shell: &Shell, kept: Kept) -> (Shell, ShellEffect) {
    let Kept {
        me,
        names,
        contacts,
        chats,
        requests,
    } = kept;
    let mut next = shell.clone();
    next.me = me.or(next.me);
    next.names = next.names.or_newer(names);
    let shown = next.requests.shows(&requests);
    let first = next.requests == Requests::unread();
    if first {
        next.requests = Requests::first(requests);
    }
    match next.link {
        Link::Opening => {
            if next.takes_a_report() {
                next = next.with_first_pages(contacts, chats);
            }
            next.stored = Stored::Read;
            (next, ShellEffect::Start)
        }
        Link::Open(_) | Link::OpenFailed(_) => {
            let read = next.with_report(contacts, chats);
            if first || shown {
                read
            } else {
                requests::due_after(read)
            }
        }
    }
}
