// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a device that was removed from its account: the screen that says
//! so, the stored chats, for reading only, and the deletion of the account data
//! ([`deletion`]).
//!
//! [`Removed`] is the whole state and [`Removed::apply`] the one way it
//! changes. It is a model of its own and not a state of the shell: no event
//! here sends, asks, adds, links or renews anything, and no effect starts
//! anything, so what a removed device must not do cannot be written. It keeps
//! the chats, the contacts and the conversation in the types of the shell,
//! which hold the rules of a page of each.

use std::sync::Arc;

use crate::model::shell::delivery::drawn_of;
use crate::model::shell::{
    Chats, Column, Contacts, Conversation, Drawn, LeftUnsent, Mark, MessageKey, Names, Op,
    PageRead, Refusal,
};
use crate::port::chat::{
    AccountKey, ChatPage, ContactLine, ContactPage, ContactsCursor, Delivery, HistoryFault,
    HistorySlice, KnownNames, ListFault, Me, Rest, StoredRequests,
};

pub mod deletion;
pub mod strings;

#[cfg(test)]
mod tests;

pub use deletion::{Deletion, DeletionEvent, Question};

/// The state of the app of a removed device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The page that is open.
    pub page: Page,
    /// The person who uses this device, once it was read.
    pub me: Option<Me>,
    /// The stored chats, the one with the newest message first.
    pub chats: Chats,
    /// The names that are compared.
    pub names: Names,
    /// The stored contacts.
    pub contacts: Contacts,
    /// The first page of both lists was read.
    pub listed: bool,
    /// The open chat.
    chat: Option<Conversation>,
    /// The number the next read of a page takes. A chat that opens takes the one of
    /// its first read as the number of its opening.
    next_read: u64,
    /// Whether message requests are stored on this device.
    pub requests: StoredRequests,
    /// The account is being locked: nothing of it is held, and only the answer
    /// of the lock is taken.
    locking: bool,
    /// Where the deletion of the account data stands.
    pub deletion: Deletion,
}

/// The two pages of a removed device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The screen that says that the device was removed.
    Notice,
    /// The stored chats, for reading only.
    Reading,
}

/// What the main pane of the stored chats shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pane<'a> {
    /// Nothing: the contacts are being read, or could not be.
    Empty,
    /// The list was read and holds no chat.
    NoChats,
    /// There are chats and none is open.
    Pick,
    /// The open chat, and the row of its contact.
    Chat(&'a Conversation, &'a ContactLine),
}

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovedEvent {
    /// "Read the messages on this device".
    ReadPressed,
    /// "Back": the screen that says that the device was removed.
    BackPressed,
    /// The row of a contact.
    ChatPressed(AccountKey),
    /// "Show older messages".
    OlderPressed,
    /// "Show more of it" under a message that is not drawn whole.
    MoreTextPressed(MessageKey),
    /// "Show more contacts".
    MorePressed,
    /// "Lock Pigeon Swarm".
    LockPressed,
    /// What the page of the chats shows was read from the profile.
    Opened {
        /// The person who uses this device.
        me: Option<Me>,
        /// The names that are compared.
        names: Arc<KnownNames>,
        /// Whether message requests are stored.
        requests: StoredRequests,
        /// The first page of the chats, or why not.
        chats: Result<ChatPage, ListFault>,
        /// The first page of the contacts, or why not.
        contacts: Result<ContactPage, ListFault>,
    },
    /// The first page of the chats was read again.
    ChatsLoaded(Result<ChatPage, ListFault>),
    /// The page after the chats was read.
    MoreChatsLoaded(Result<ChatPage, ListFault>),
    /// The first page of the contacts was read again.
    ContactsLoaded(Result<ContactPage, ListFault>),
    /// The page after the contacts was read.
    MoreLoaded(Result<ContactPage, ListFault>),
    /// A page of a chat was read.
    PageLoaded {
        /// The read that asked.
        read: PageRead,
        /// The page, or why not.
        answer: Result<HistorySlice, HistoryFault>,
    },
    /// The account is closed.
    Locked,
    /// Something happened to the deletion of the account data.
    Deletion(DeletionEvent),
}

impl RemovedEvent {
    /// A press of the person on a page of the stored chats or on the notice.
    const fn is_a_press(&self) -> bool {
        self.is_another_press() || matches!(self, Self::MoreTextPressed(_))
    }

    /// A press of the person that is not "Show more of it": it ends what the
    /// page says of the last one.
    const fn is_another_press(&self) -> bool {
        matches!(
            self,
            Self::ReadPressed
                | Self::BackPressed
                | Self::ChatPressed(_)
                | Self::OlderPressed
                | Self::MorePressed
                | Self::LockPressed
        )
    }
}

/// What the driver must do after an event was taken. Each one reads the
/// profile, closes it or deletes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovedEffect {
    /// Nothing.
    None,
    /// Read the person, whether requests are stored, the chats and the
    /// contacts.
    Open,
    /// Read the chats again from the first page, as many rows as `keep`.
    LoadChats {
        /// The rows shown now.
        keep: usize,
    },
    /// Read the page of chats after the cursor.
    LoadMoreChats(ContactsCursor),
    /// Read the contacts again from the first page, as many rows as `keep`.
    LoadContacts {
        /// The rows shown now.
        keep: usize,
    },
    /// Read the page of contacts after the cursor.
    LoadMore(ContactsCursor),
    /// Read a page of the history. The answer comes back with the read.
    LoadPage(PageRead),
    /// Close the account.
    Lock,
    /// The account is closed: the window reads the folder again, as after a
    /// lock.
    ReturnToUnlock,
    /// Delete the profile, with the password beside this effect.
    DeleteProfile,
    /// The account is closed and its page stays: the notices about its devices
    /// leave the window.
    AccountClosed,
    /// The account data is gone: the window goes to the first screen.
    ReturnToStart,
    /// The account was closed by its deletion: the window reads the folder
    /// again. Nobody locked the app, so no screen says so.
    ReadFolderAgain,
    /// Close the window.
    CloseApp,
}

/// What [`Removed::apply`] did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The event was taken. The driver performs the effect.
    Moved(RemovedEffect),
    /// The event was refused. Nothing changed.
    Refused(Refusal),
}

/// What is said of an own message in `state` on a device that never sends
/// again. Nobody can say whether a node has a copy of one that still waits here,
/// so it is not known whether it arrived, at any place or at some.
const fn never_sent(state: Delivery) -> Delivery {
    match state {
        Delivery::Waiting | Delivery::Paused => Delivery::NotKnown,
        Delivery::Partly(Rest::Waiting | Rest::Paused) => Delivery::Partly(Rest::Lost),
        Delivery::Sent
        | Delivery::Partly(Rest::NoAnswer | Rest::Lost)
        | Delivery::NoAnswer
        | Delivery::NotKnown
        | Delivery::Unconfirmed(_)
        | Delivery::NotDelivered => state,
    }
}

/// The next state and the effect, or why not.
type Step = Result<(Removed, RemovedEffect), Refusal>;

impl Removed {
    /// The open chat.
    #[must_use]
    pub const fn chat(&self) -> Option<&Conversation> {
        self.chat.as_ref()
    }

    /// Whether the account is being locked.
    #[must_use]
    pub const fn is_locking(&self) -> bool {
        self.locking
    }

    /// The app as the window first shows it: the screen that says that the
    /// device was removed. Nothing was read.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            page: Page::Notice,
            me: None,
            chats: Chats::empty(),
            names: Names::unread(),
            contacts: Contacts::empty(),
            listed: false,
            chat: None,
            next_read: 0,
            requests: StoredRequests::None,
            locking: false,
            deletion: Deletion::Idle,
        }
    }

    /// Takes an event. The only way the state changes.
    pub fn apply(&mut self, event: RemovedEvent) -> Outcome {
        let another_press = event.is_another_press();
        match self.step(event) {
            Ok((mut next, effect)) => {
                if another_press && let Some(chat) = &mut next.chat {
                    chat.cuts.quiet();
                }
                *self = next;
                Outcome::Moved(effect)
            }
            Err(refusal) => Outcome::Refused(refusal),
        }
    }

    /// The side column of the stored chats, with no number of new messages: the
    /// screen draws none. An own newest message shows what [`Removed::drawn`] shows
    /// of it.
    #[must_use]
    pub fn column(&self) -> Column {
        let known = self.listed && !self.has_a_fault();
        let unsent = self.chats.unsent.iter().map(|row| row.account).collect();
        let mut column = Column::of(&self.chats, &self.contacts, known, &unsent, &self.names);
        for row in &mut column.rows {
            row.unread = 0;
            if let Some(last) = &mut row.last {
                last.delivery = last.delivery.map(never_sent);
            }
        }
        column
    }

    /// Whether a list could not be read.
    const fn has_a_fault(&self) -> bool {
        self.contacts.fault.is_some() || self.chats.fault.is_some()
    }

    /// What the main pane of the stored chats shows.
    #[must_use]
    pub fn pane(&self) -> Pane<'_> {
        if let Some(chat) = &self.chat
            && let Some(row) = self.row(chat.with)
        {
            return Pane::Chat(chat, row);
        }
        let lists = [&self.contacts.rows, &self.chats.unsent];
        if !self.chats.rows.is_empty() || lists.iter().any(|rows| !rows.is_empty()) {
            return Pane::Pick;
        }
        let whole = self.contacts.unreadable == 0 && self.column().has_no_chat();
        if whole { Pane::NoChats } else { Pane::Empty }
    }

    /// The stored messages of the open chat, oldest first, each own one with
    /// where it is. Nothing is sent from here: none waits, and none offers a second
    /// send. One whose text stands below says so, as before the removal.
    #[must_use]
    pub fn drawn(&self) -> Vec<Drawn<'_>> {
        let Some(chat) = &self.chat else {
            return Vec::new();
        };
        let lines = chat.lines.values().collect();
        let below = chat.left_unsent().map(|unsent| &unsent.text);
        let mut drawn = drawn_of(lines, below, false, |_| true);
        for one in &mut drawn {
            if let Some(Mark::Under(state)) = one.mark {
                one.mark = Some(Mark::Under(never_sent(state)));
            }
        }
        drawn
    }

    /// The messages of the open chat that were not sent. Nothing sends them from
    /// here, and nothing deletes one.
    #[must_use]
    pub fn left_unsent(&self) -> LeftUnsent<'_> {
        LeftUnsent {
            texts: self
                .chat
                .iter()
                .flat_map(Conversation::left_unsent)
                .collect(),
            ..LeftUnsent::default()
        }
    }

    /// The row of `account`: of its chat, else of the contacts.
    fn row(&self, account: AccountKey) -> Option<&ContactLine> {
        self.chats
            .rows
            .iter()
            .map(|row| &row.contact)
            .chain(&self.contacts.rows)
            .chain(&self.chats.unsent)
            .find(|row| row.account == account)
    }

    /// The next state for `event`, or why the event is refused.
    fn step(&self, event: RemovedEvent) -> Step {
        if self.locking {
            return Self::closing(&event);
        }
        if let RemovedEvent::Deletion(event) = event {
            return self.on_deletion(event);
        }
        match self.deletion {
            Deletion::Idle => {}
            // The question lies over the page, whose reads can still end.
            Deletion::Asking(_) | Deletion::Running(_) => {
                if event.is_a_press() {
                    return Err(Refusal::Busy);
                }
            }
            Deletion::Ended(_) => return Err(Refusal::Unexpected),
        }
        match event {
            RemovedEvent::ReadPressed => Ok(self.read()),
            RemovedEvent::BackPressed => Ok((
                Self {
                    page: Page::Notice,
                    ..self.clone()
                },
                RemovedEffect::None,
            )),
            RemovedEvent::ChatPressed(account) => self.open(account),
            RemovedEvent::OlderPressed => {
                let mut next = self.clone();
                let number = next.take_read();
                let chat = next.chat.as_mut().ok_or(Refusal::Unexpected)?;
                let older = chat.next_older()?;
                let read = chat.asks(Op::new(number), Some(older));
                Ok((next, RemovedEffect::LoadPage(read)))
            }
            RemovedEvent::MoreTextPressed(message) => {
                let mut next = self.clone();
                let chat = next.chat.as_mut().ok_or(Refusal::Unexpected)?;
                let text = match message {
                    MessageKey::Stored(row) => chat.line(row).map(|line| &line.text),
                    MessageKey::Unsent(row) => chat.unsent_text(row),
                    MessageKey::Session(_) | MessageKey::Pending(_) | MessageKey::Request(_) => {
                        None
                    }
                };
                let text = text.ok_or(Refusal::Unexpected)?.clone();
                chat.cuts.more(message, text.as_text())?;
                Ok((next, RemovedEffect::None))
            }
            RemovedEvent::MorePressed => self.more(),
            RemovedEvent::LockPressed => Ok((
                Self {
                    locking: true,
                    ..Self::new()
                },
                RemovedEffect::Lock,
            )),
            RemovedEvent::Opened {
                me,
                names,
                requests,
                chats,
                contacts,
            } => {
                let mut next = self.with_contacts(self.first_page(contacts));
                next.chats = Chats::opened(chats);
                next.me = me;
                next.names = next.names.or_newer(names);
                next.requests = requests;
                next.listed = true;
                Ok((next, RemovedEffect::None))
            }
            RemovedEvent::ChatsLoaded(answer) => Ok((
                self.with_chats(self.first_chats(answer)),
                RemovedEffect::None,
            )),
            RemovedEvent::MoreChatsLoaded(answer) => Ok(self.more_chats_loaded(answer)),
            RemovedEvent::ContactsLoaded(answer) => Ok((
                self.with_contacts(self.first_page(answer)),
                RemovedEffect::None,
            )),
            RemovedEvent::MoreLoaded(answer) => Ok(self.more_loaded(answer)),
            RemovedEvent::PageLoaded { read, answer } => {
                let mut next = self.clone();
                let chat = next.chat.as_mut().ok_or(Refusal::Unexpected)?;
                // No message is followed: no node is asked, so its state stays as it was read.
                chat.answered(read, answer)?;
                Ok((next, RemovedEffect::None))
            }
            RemovedEvent::Locked | RemovedEvent::Deletion(_) => Err(Refusal::Unexpected),
        }
    }

    /// An event while the account closes: only the answer of the lock is taken.
    const fn closing(event: &RemovedEvent) -> Step {
        match event {
            RemovedEvent::Locked => Ok((Self::new(), RemovedEffect::ReturnToUnlock)),
            RemovedEvent::ReadPressed
            | RemovedEvent::BackPressed
            | RemovedEvent::ChatPressed(_)
            | RemovedEvent::OlderPressed
            | RemovedEvent::MoreTextPressed(_)
            | RemovedEvent::MorePressed
            | RemovedEvent::LockPressed => Err(Refusal::Busy),
            RemovedEvent::Opened { .. }
            | RemovedEvent::ChatsLoaded(_)
            | RemovedEvent::MoreChatsLoaded(_)
            | RemovedEvent::Deletion(_)
            | RemovedEvent::ContactsLoaded(_)
            | RemovedEvent::MoreLoaded(_)
            | RemovedEvent::PageLoaded { .. } => Err(Refusal::Unexpected),
        }
    }

    /// "Show more contacts": the chats first, then the contacts with no message.
    fn more(&self) -> Step {
        if self.chats.loading || self.contacts.loading {
            return Err(Refusal::Busy);
        }
        if let Some(cursor) = self.chats.more {
            return Ok((
                self.with_chats(self.chats.paging()),
                RemovedEffect::LoadMoreChats(cursor),
            ));
        }
        let cursor = self.contacts.more.ok_or(Refusal::Unexpected)?;
        Ok((
            self.with_contacts(self.contacts.reading()),
            RemovedEffect::LoadMore(cursor),
        ))
    }

    /// The page of the stored chats. They are read when it opens for the first
    /// time, and again after a read that failed.
    fn read(&self) -> (Self, RemovedEffect) {
        let mut next = self.clone();
        next.page = Page::Reading;
        let known = self.listed && !self.has_a_fault();
        if self.contacts.loading || known {
            return (next, RemovedEffect::None);
        }
        next.contacts = self.contacts.reading();
        (next, RemovedEffect::Open)
    }

    /// The chat with `account`, whose newest page is read. The open chat stays
    /// as it is, unless its messages could not be read: then it is read again.
    fn open(&self, account: AccountKey) -> Step {
        if self.row(account).is_none() {
            return Err(Refusal::Unexpected);
        }
        if let Some(chat) = &self.chat
            && chat.with == account
            && chat.fault().is_none()
        {
            return Ok((self.clone(), RemovedEffect::None));
        }
        let mut next = self.clone();
        let number = next.take_read();
        let mut chat = Conversation {
            opening: number,
            ..Conversation::new(account)
        };
        let read = chat.asks(Op::new(number), None);
        next.chat = Some(chat);
        Ok((next, RemovedEffect::LoadPage(read)))
    }

    /// The number of the next read of a page, which it takes.
    const fn take_read(&mut self) -> u64 {
        let number = self.next_read;
        self.next_read = number.wrapping_add(1);
        number
    }

    /// The contacts after a read of the first page.
    fn first_page(&self, answer: Result<ContactPage, ListFault>) -> Contacts {
        match answer {
            Ok(page) => Contacts::replaced(page, &[]),
            Err(fault) => self.contacts.failed(fault),
        }
    }

    /// The chats after a read of the first page: the rows stay after a fault.
    fn first_chats(&self, answer: Result<ChatPage, ListFault>) -> Chats {
        match answer {
            Ok(page) => Chats::opened(Ok(page)),
            Err(fault) => Chats {
                loading: false,
                paging: false,
                fault: Some(fault),
                ..self.chats.clone()
            },
        }
    }

    /// As [`Removed::more_loaded`], for the chats.
    fn more_chats_loaded(&self, answer: Result<ChatPage, ListFault>) -> (Self, RemovedEffect) {
        let chats = match answer {
            Ok(page) => self.chats.followed_by(page),
            Err(ListFault::Changed) => {
                let keep = self.chats.rows.len();
                return (self.clone(), RemovedEffect::LoadChats { keep });
            }
            Err(fault @ (ListFault::Store | ListFault::Closed | ListFault::Unclassified)) => {
                self.first_chats(Err(fault))
            }
        };
        (self.with_chats(chats), RemovedEffect::None)
    }

    /// The answer of the page after the contacts. A list that changed is read
    /// again from its first page.
    fn more_loaded(&self, answer: Result<ContactPage, ListFault>) -> (Self, RemovedEffect) {
        let contacts = match answer {
            Ok(page) => self.contacts.followed_by(page),
            Err(ListFault::Changed) => {
                let keep = self.contacts.rows.len();
                return (
                    self.with_contacts(self.contacts.reading()),
                    RemovedEffect::LoadContacts { keep },
                );
            }
            Err(fault @ (ListFault::Store | ListFault::Closed | ListFault::Unclassified)) => {
                self.contacts.failed(fault)
            }
        };
        (self.with_contacts(contacts), RemovedEffect::None)
    }

    /// This state with the chats `chats`.
    fn with_chats(&self, chats: Chats) -> Self {
        Self {
            chats,
            ..self.clone()
        }
    }

    /// This state with the contacts `contacts`.
    fn with_contacts(&self, contacts: Contacts) -> Self {
        Self {
            contacts,
            ..self.clone()
        }
    }
}

impl Default for Removed {
    fn default() -> Self {
        Self::new()
    }
}
