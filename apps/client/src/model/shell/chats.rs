// SPDX-License-Identifier: AGPL-3.0-only
//! The chats of the side column, and the column itself: the chats, the one
//! with the newest message first, then the contacts with no message.
//!
//! - A step that changes a chat (a message received or sent, a new delivery
//!   state, a deletion, another name) only marks the list as due. One step asks
//!   the port once, so the read starts when the calls that step led to ask for
//!   nothing more (`Shell::with_due_read`). One read runs at a time.
//! - The answer of a read that something overtook is dropped, and the list is
//!   read again. A fault keeps the rows.
//! - The contacts with no message show once the chats are read to their end:
//!   until then a contact could have a chat on a later page.

use super::{Main, Refusal, Removal, Shell, ShellEffect, Step, alias::Alias};
use crate::port::chat::{
    AccountKey, ChatPage, ChatRowLine, ContactLine, ContactsCursor, LastMessage, ListFault,
};

/// The chats the shell holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chats {
    /// The rows, in the order of the port.
    pub rows: Vec<ChatRowLine>,
    /// Where the page after the rows starts; `None` when the list ends with
    /// them.
    pub more: Option<ContactsCursor>,
    /// A read of the list runs.
    pub loading: bool,
    /// The read that runs is the one of the page after the rows.
    pub paging: bool,
    /// Something changed the list since the last read started: it is read once
    /// more.
    pub due: bool,
    /// Why the last read failed; the rows of the read before stay.
    pub fault: Option<ListFault>,
}

impl Chats {
    /// No chat yet.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rows: Vec::new(),
            more: None,
            loading: false,
            paging: false,
            due: false,
            fault: None,
        }
    }

    /// The list the account opened with.
    pub(super) fn opened(answer: Result<ChatPage, ListFault>) -> Self {
        match answer {
            Ok(page) => Self {
                rows: page.rows,
                more: page.more,
                ..Self::empty()
            },
            Err(fault) => Self {
                fault: Some(fault),
                ..Self::empty()
            },
        }
    }

    /// How many rows a read from the first page asks for: as many as the
    /// person has scrolled to, and the whole list when its end shows, so a chat
    /// that is new does not push the last one off the page.
    const fn keep(&self) -> usize {
        match self.more {
            None if !self.rows.is_empty() => usize::MAX,
            None | Some(_) => self.rows.len(),
        }
    }

    /// The newest message of the chat with `account`.
    pub(super) fn last(&self, account: AccountKey) -> Option<&LastMessage> {
        self.rows
            .iter()
            .find(|row| row.contact.account == account)
            .map(|row| &row.last)
    }

    /// The number of new messages read for the chat with `account`.
    pub(super) fn unread(&self, account: AccountKey) -> u64 {
        self.rows
            .iter()
            .find(|row| row.contact.account == account)
            .map_or(0, |row| row.unread)
    }
}

/// One row of the side column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnRow {
    /// The contact.
    pub contact: ContactLine,
    /// The newest message of the chat; `None` for a contact with no message.
    pub last: Option<LastMessage>,
    /// The number of new messages to draw; 0 draws nothing.
    pub unread: u64,
    /// A message of the contact found no room in the history, and the chat was
    /// not opened since.
    pub unsaved: bool,
}

/// What the side column shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    /// The rows, top first.
    pub rows: Vec<ColumnRow>,
    /// Whether the store said which rows there are, so no row means no chat.
    pub known: bool,
    /// Whether more rows can be read.
    pub more: bool,
    /// The read of more rows runs.
    pub loading: bool,
    /// How many contacts the store holds that this device cannot read.
    pub unreadable: usize,
    /// Why the last read of the chats failed.
    pub chats_fault: Option<ListFault>,
    /// Why the last read of the contacts failed.
    pub contacts_fault: Option<ListFault>,
}

impl Shell {
    /// The side column.
    #[must_use]
    pub fn column(&self) -> Column {
        let mut rows: Vec<ColumnRow> = self
            .chats
            .rows
            .iter()
            .map(|row| ColumnRow {
                contact: row.contact.clone(),
                last: Some(row.last.clone()),
                unsaved: self.unsaved.on_row(row.contact.account),
                unread: self.unread(row.contact.account),
            })
            .collect();
        let whole = self.chats.more.is_none();
        if whole {
            rows.extend(self.with_no_chat().map(|contact| ColumnRow {
                contact: contact.clone(),
                last: None,
                unread: 0,
                unsaved: self.unsaved.on_row(contact.account),
            }));
        }
        Column {
            rows,
            known: self.lists_known(),
            more: !whole || self.contacts.more.is_some(),
            loading: if whole {
                self.contacts.loading && self.contacts.more.is_some()
            } else {
                self.chats.paging
            },
            unreadable: self.contacts.unreadable,
            chats_fault: self.chats.fault,
            contacts_fault: self.contacts.fault,
        }
    }

    /// The contacts read that no chat read is with, in the order of the
    /// contact list.
    fn with_no_chat(&self) -> impl Iterator<Item = &ContactLine> {
        self.contacts
            .rows
            .iter()
            .filter(|row| self.chats.last(row.account).is_none())
    }

    /// Every contact the shell holds, each once: those of the chats, then the
    /// others.
    #[must_use]
    pub fn held(&self) -> Vec<ContactLine> {
        self.chats
            .rows
            .iter()
            .map(|row| &row.contact)
            .chain(self.with_no_chat())
            .cloned()
            .collect()
    }

    /// The row of the contact `account`: of its chat, else of the contacts.
    #[must_use]
    pub fn row(&self, account: AccountKey) -> Option<&ContactLine> {
        self.chats
            .rows
            .iter()
            .map(|row| &row.contact)
            .chain(&self.contacts.rows)
            .find(|row| row.account == account)
    }

    /// Whether the shell holds the contact `account`.
    #[must_use]
    pub fn holds(&self, account: AccountKey) -> bool {
        self.row(account).is_some()
    }

    /// Every row of the contact `account`, to change.
    pub(super) fn rows_of(
        &mut self,
        account: AccountKey,
    ) -> impl Iterator<Item = &mut ContactLine> {
        self.chats
            .rows
            .iter_mut()
            .map(|row| &mut row.contact)
            .chain(&mut self.contacts.rows)
            .filter(move |row| row.account == account)
    }

    /// This shell with the contacts `lines`, just read, in the rows of their
    /// chats too. So a read of the contacts is enough to show a changed key,
    /// also when the chats cannot be read after it.
    pub(super) fn with_lines(mut self, lines: &[ContactLine]) -> Self {
        for line in lines {
            for row in &mut self.chats.rows {
                if row.contact.account == line.account {
                    row.contact = line.clone();
                }
            }
        }
        self
    }

    /// The chats are read again once nothing else is asked for.
    pub(super) const fn chats_due(mut self) -> Self {
        self.chats.due = true;
        self
    }

    /// This shell and `effect`, or the read of the chats when it is due and
    /// nothing else is asked for.
    pub(super) fn with_due_read(mut self, effect: ShellEffect) -> (Self, ShellEffect) {
        let idle = effect == ShellEffect::None;
        if !idle || !self.chats.due || self.chats.loading {
            return (self, effect);
        }
        self.chats.due = false;
        self.chats.loading = true;
        let keep = self.chats.keep();
        (self, ShellEffect::LoadChats { keep })
    }

    /// This shell after a list was read again over `before`. A contact whose
    /// details or conversation are open can be on a page not read: it keeps its
    /// row. One that is in neither list, both read to their end, is gone: the
    /// home shows, and a question about it has nobody to name.
    pub(super) fn after_a_read(mut self, before: &Self) -> Self {
        let open = match &self.main {
            Main::Contact(details) => Some(details.account),
            Main::Conversation(chat) => Some(chat.with),
            Main::Home | Main::Requests(_) => None,
        };
        if let Some(account) = open.filter(|account| !self.holds(*account)) {
            let whole = self.contacts.more.is_none() && self.chats.more.is_none();
            match before.row(account).filter(|_| !whole) {
                Some(row) => self.contacts.rows.push(row.clone()),
                None => self.main = Main::Home,
            }
        }
        if let Some(Removal::Asking { with, .. }) = &self.removal
            && !self.holds(with.account)
        {
            self.removal = None;
        }
        if let Some(Alias::Asking { with, .. }) = &self.alias
            && !self.holds(with.account)
        {
            self.alias = None;
        }
        self
    }
}

/// The answer of `chats` from the first page: the rows are replaced, or the
/// fault is kept and the rows stay.
pub(super) fn loaded(shell: &Shell, answer: Result<ChatPage, ListFault>) -> Shell {
    let mut next = read_ended(shell);
    if next.chats.due {
        return next;
    }
    match answer {
        Ok(page) => {
            next.chats.rows = page.rows;
            next.chats.more = page.more;
            next.chats.fault = None;
            next.marks.settled();
            next.after_a_read(shell)
        }
        Err(fault) => {
            next.chats.fault = Some(fault);
            next
        }
    }
}

/// "Show more contacts" while the chats have a page not read.
pub(super) fn more(shell: &Shell, cursor: ContactsCursor) -> Step {
    if shell.chats.loading {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    next.chats.loading = true;
    next.chats.paging = true;
    Ok((next, ShellEffect::LoadMoreChats(cursor)))
}

/// The answer of `chats` after a cursor: its rows come after the rows shown.
/// The list is read again from its first page when it changed since the page
/// before.
pub(super) fn more_loaded(shell: &Shell, answer: Result<ChatPage, ListFault>) -> Shell {
    let mut next = read_ended(shell);
    if next.chats.due {
        return next;
    }
    match answer {
        Ok(page) => {
            let rows = page
                .rows
                .into_iter()
                .filter(|row| shell.chats.last(row.contact.account).is_none());
            next.chats.rows.extend(rows);
            next.chats.more = page.more;
            next.chats.fault = None;
            next
        }
        Err(ListFault::Changed) => next.chats_due(),
        Err(fault) => {
            next.chats.fault = Some(fault);
            next
        }
    }
}

/// This shell with no read of the chats running.
fn read_ended(shell: &Shell) -> Shell {
    let mut next = shell.clone();
    next.chats.loading = false;
    next.chats.paging = false;
    next
}
