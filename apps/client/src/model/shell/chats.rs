// SPDX-License-Identifier: AGPL-3.0-only
//! The chats of the side column, and the column itself: the contacts with a
//! message that was not sent and no chat read, then the chats, the one with the
//! newest message first, then the contacts with no message.
//!
//! - A step that changes a chat (a message received or sent, a new delivery
//!   state, a deletion, another name) only marks the list as due. One step asks
//!   the port once, so the read starts when the calls that step led to ask for
//!   nothing more (`Shell::due_chats`). One read runs at a time.
//! - The answer of a read that something overtook is dropped, and the list is
//!   read again. A fault keeps the rows.
//! - The contacts with no message show once the chats are read to their end:
//!   until then a contact could have a chat on a later page.

use std::collections::BTreeSet;

use super::{
    Contacts, Main, Names, Refusal, Removal, Shell, ShellEffect, ShortNumber, Step, alias::Alias,
};
use crate::port::chat::{
    AccountKey, ChatContact, ChatPage, ChatRowLine, ContactFacts, ContactLine, ContactsCursor,
    Delivery, HasWritten, LastMessage, ListFault,
};

/// The chats the shell holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chats {
    /// The rows, in the order of the port.
    pub rows: Vec<ChatRowLine>,
    /// How many chats of the pages read this device cannot read.
    pub unreadable: usize,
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
    /// The contacts with a message that was not sent, whatever page their chat is
    /// on.
    pub unsent: Vec<ContactLine>,
}

impl Chats {
    /// No chat yet.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rows: Vec::new(),
            unreadable: 0,
            more: None,
            loading: false,
            paging: false,
            due: false,
            fault: None,
            unsent: Vec::new(),
        }
    }

    /// The list the account opened with.
    pub(in crate::model) fn opened(answer: Result<ChatPage, ListFault>) -> Self {
        match answer {
            Ok(page) => Self {
                rows: page.rows,
                unreadable: page.unreadable,
                more: page.more,
                unsent: page.unsent,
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
            None if !self.rows.is_empty() || self.unreadable > 0 => usize::MAX,
            None | Some(_) => self.rows.len(),
        }
    }

    /// These chats while the page after the rows is read.
    pub(in crate::model) fn paging(&self) -> Self {
        Self {
            loading: true,
            paging: true,
            ..self.clone()
        }
    }

    /// These chats with the rows of `page` after them, and its chats that
    /// cannot be read added to the count. A chat that is shown already keeps
    /// its place.
    pub(in crate::model) fn followed_by(&self, page: ChatPage) -> Self {
        let mut next = self.clone();
        let new = page
            .rows
            .into_iter()
            .filter(|row| self.last(row.contact.account).is_none());
        next.rows.extend(new);
        next.unreadable += page.unreadable;
        next.more = page.more;
        next.loading = false;
        next.paging = false;
        next.fault = None;
        next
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
    /// The start of its account number, when another account can be shown by a
    /// name like its own.
    pub mark: Option<ShortNumber>,
    /// The newest message of the chat; `None` for a contact with no message.
    pub last: Option<LastMessage>,
    /// The number of new messages to draw; 0 draws nothing.
    pub unread: u64,
    /// A message of the contact found no room in the history, and the chat was
    /// not opened since.
    pub unsaved: bool,
    /// A message to the contact was not sent: the row says so in the place of the
    /// newest message.
    pub unsent: bool,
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
    /// How many chats of the pages read this device cannot read. A contact that
    /// cannot be read and has a chat is in both counts.
    pub unreadable_chats: usize,
    /// Why the last read of the chats failed.
    pub chats_fault: Option<ListFault>,
    /// Why the last read of the contacts failed.
    pub contacts_fault: Option<ListFault>,
}

impl Column {
    /// The column of `chats` and `contacts`, each chat with the number of new
    /// messages that was read with it, and with no mark of unsaved messages:
    /// the lists do not say whether a row has one. `known` says whether both
    /// lists were read, `names` which names look equal, and `unsent` which
    /// contacts have a message that was not sent. One of them with no chat on
    /// the pages read is over the chats, until its page is read.
    pub(in crate::model) fn of(
        chats: &Chats,
        contacts: &Contacts,
        known: bool,
        unsent: &BTreeSet<AccountKey>,
        names: &Names,
    ) -> Self {
        let row_of = |contact: &ContactLine, last: Option<&LastMessage>, unread| ColumnRow {
            contact: contact.clone(),
            mark: names.mark(contact),
            last: last.cloned(),
            unread,
            unsaved: false,
            unsent: unsent.contains(&contact.account),
        };
        let (not_sent, others): (Vec<_>, Vec<_>) =
            with_no_chat(chats, contacts).partition(|contact| unsent.contains(&contact.account));
        let mut rows: Vec<ColumnRow> = not_sent
            .into_iter()
            .map(|contact| row_of(contact, None, 0))
            .collect();
        rows.extend(
            chats
                .rows
                .iter()
                .map(|row| row_of(&row.contact, Some(&row.last), row.unread)),
        );
        let whole = chats.more.is_none();
        if whole {
            rows.extend(others.into_iter().map(|contact| row_of(contact, None, 0)));
        }
        Self {
            rows,
            known,
            more: !whole || contacts.more.is_some(),
            loading: if whole {
                contacts.loading && contacts.more.is_some()
            } else {
                chats.paging
            },
            unreadable: contacts.unreadable,
            unreadable_chats: chats.unreadable,
            chats_fault: chats.fault,
            contacts_fault: contacts.fault,
        }
    }

    /// Whether it is known that there is no chat: every page was read, and none
    /// had a chat, not even one this device cannot read.
    #[must_use]
    pub const fn has_no_chat(&self) -> bool {
        self.known && self.rows.is_empty() && !self.more && self.unreadable_chats == 0
    }
}

/// The contacts read that no chat read is with, each once: the ones with a
/// message that was not sent, then the others in the order of the contact list.
fn with_no_chat<'a>(
    chats: &'a Chats,
    contacts: &'a Contacts,
) -> impl Iterator<Item = &'a ContactLine> {
    let in_chats = chats.rows.iter().map(|row| row.contact.account);
    left_out(&chats.unsent, &contacts.rows, in_chats, |row| row.account)
}

/// The items of `first`, then those of `then` that are not in `first`, without
/// the ones in `listed`. Two items are the same one when `key` says so. The keys
/// are gathered once, so a list twice as long takes about twice the work.
pub(super) fn left_out<'a, T, K: Ord>(
    first: &'a [T],
    then: &'a [T],
    listed: impl Iterator<Item = K>,
    key: impl Fn(&T) -> K + Copy,
) -> impl Iterator<Item = &'a T> {
    let named: BTreeSet<K> = first.iter().map(key).collect();
    let listed: BTreeSet<K> = listed.collect();
    first
        .iter()
        .chain(then.iter().filter(move |item| !named.contains(&key(item))))
        .filter(move |item| !listed.contains(&key(item)))
}

impl Shell {
    /// The side column. While a send to a contact runs whose message can be the
    /// newest one of the chat, no row says that it may be lost: it waits.
    #[must_use]
    pub fn column(&self) -> Column {
        let mut column = Column::of(
            &self.chats,
            &self.contacts,
            self.lists_known(),
            &self.with_unsent(),
            &self.names,
        );
        for row in &mut column.rows {
            row.unread = self.unread_of(row.contact.account, row.unread);
            row.unsaved = self.unsaved.on_row(row.contact.account);
            if let Some(last) = &mut row.last
                && matches!(
                    last.delivery,
                    Some(Delivery::NotDelivered | Delivery::Unconfirmed(_))
                )
                && self.sends_unplaced(row.contact.account)
            {
                last.delivery = Some(Delivery::Waiting);
            }
        }
        column
    }

    /// Every contact the shell holds, each once: those of the chats, then the
    /// others.
    #[must_use]
    pub fn held(&self) -> Vec<ContactLine> {
        self.chats
            .rows
            .iter()
            .map(|row| &row.contact)
            .chain(with_no_chat(&self.chats, &self.contacts))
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
            .chain(&self.chats.unsent)
            .find(|row| row.account == account)
    }

    /// What the library keeps about how the contact `account` came to be one: as
    /// it was read with its open chat, else as its row of the contact list says
    /// it. Not known for any other contact on a page of that list not read.
    #[must_use]
    pub fn facts(&self, account: AccountKey) -> ContactFacts {
        let chat = self.chat().filter(|chat| chat.with == account);
        match chat.and_then(|chat| chat.contact.answer()) {
            Some(ChatContact::Held(facts)) => facts,
            Some(ChatContact::NoContact | ChatContact::NotKnown) => ContactFacts::NOT_KNOWN,
            None => self.listed_facts(account),
        }
    }

    /// As its row of the contact list says it.
    fn listed_facts(&self, account: AccountKey) -> ContactFacts {
        self.contacts
            .rows
            .iter()
            .find(|row| row.account == account)
            .map_or(ContactFacts::NOT_KNOWN, |row| row.facts)
    }

    /// This shell once a message of `from` was stored: what a row read before it
    /// says of the messages of `from` is out of date, so it says nothing until
    /// the list is read again. The answer of a read that runs is as old.
    pub(super) fn heard(mut self, from: AccountKey) -> Self {
        for row in self.rows_of(from) {
            row.facts = row.facts.after_a_message();
        }
        if let Some(chat) = self.chat_mut().filter(|chat| chat.with == from) {
            chat.contact.heard();
        }
        if self.contacts.loading && self.listed_facts(from).has_written != HasWritten::Yes {
            self.contacts.again = true;
        }
        self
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
            .chain(&mut self.chats.unsent)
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
            for row in &mut self.chats.unsent {
                if row.account == line.account {
                    *row = line.clone();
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

    /// The read of the chats when it is due and none runs: this shell with it
    /// running, and its call.
    pub(super) fn due_chats(&self) -> Option<(Self, ShellEffect)> {
        if !self.chats.due || self.chats.loading {
            return None;
        }
        let mut next = self.clone();
        next.chats.due = false;
        next.chats.loading = true;
        let keep = next.chats.keep();
        Some((next, ShellEffect::LoadChats { keep }))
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
        // Its chat alone does not say how the contact was added.
        let row_in = |contacts: &Contacts| {
            let mut rows = contacts.rows.iter();
            rows.find(|row| Some(row.account) == open).cloned()
        };
        if self.contacts.more.is_some()
            && row_in(&self.contacts).is_none()
            && let Some(row) = row_in(&before.contacts)
        {
            self.contacts.rows.push(row);
        }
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
            next.chats.unreadable = page.unreadable;
            next.chats.more = page.more;
            next.chats.unsent = page.unsent;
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
    next.chats = shell.chats.paging();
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
            next.chats = next.chats.followed_by(page);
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
