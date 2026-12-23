// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a device that was removed from its account: the screen that says
//! so, and the stored chats, for reading only.
//!
//! [`Removed`] is the whole state and [`Removed::apply`] the one way it
//! changes. It is a model of its own and not a state of the shell: no event
//! here sends, asks, adds, links or renews anything, and no effect starts
//! anything, so what a removed device must not do cannot be written. It keeps
//! the contacts and the conversation in the types of the shell, which hold the
//! rules of a page of each.

use crate::model::shell::delivery::drawn_of;
use crate::model::shell::{Contacts, Conversation, Drawn, Mark, MessageKey, Refusal};
use crate::port::chat::{
    AccountKey, ContactLine, ContactPage, ContactsCursor, Delivery, HistoryFault, HistoryPosition,
    HistorySlice, ListFault, Me, Rest, StoredRequests,
};

#[cfg(test)]
mod tests;

/// The state of the app of a removed device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The page that is open.
    pub page: Page,
    /// The person who uses this device, once it was read.
    pub me: Option<Me>,
    /// The contacts with a stored chat.
    pub contacts: Contacts,
    /// The first page of the contacts was read.
    pub listed: bool,
    /// The open chat.
    pub chat: Option<Conversation>,
    /// Whether message requests are stored on this device.
    pub requests: StoredRequests,
    /// The account is being locked: nothing of it is held, and only the answer
    /// of the lock is taken.
    pub locking: bool,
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
        /// Whether message requests are stored.
        requests: StoredRequests,
        /// The first page of the contacts, or why not.
        contacts: Result<ContactPage, ListFault>,
    },
    /// The first page of the contacts was read again.
    ContactsLoaded(Result<ContactPage, ListFault>),
    /// The page after the rows was read.
    MoreLoaded(Result<ContactPage, ListFault>),
    /// A page of the chat with `with`, asked with `older`, was read.
    PageLoaded {
        /// The contact.
        with: AccountKey,
        /// The place the page was asked to end before; `None` for the newest.
        older: Option<HistoryPosition>,
        /// The page, or why not.
        answer: Result<HistorySlice, HistoryFault>,
    },
    /// The account is closed.
    Locked,
}

impl RemovedEvent {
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
/// profile or closes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovedEffect {
    /// Nothing.
    None,
    /// Read the person, whether requests are stored, and the contacts.
    Open,
    /// Read the contacts again from the first page, as many rows as `keep`.
    LoadContacts {
        /// The rows shown now.
        keep: usize,
    },
    /// Read the page of contacts after the cursor.
    LoadMore(ContactsCursor),
    /// Read a page of the history.
    LoadPage {
        /// The contact.
        with: AccountKey,
        /// The place the page ends before; `None` for the newest.
        older: Option<HistoryPosition>,
    },
    /// Close the account.
    Lock,
    /// The account is closed: the window goes back to the unlock screen.
    ReturnToUnlock,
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
/// again: what still waits here is not delivered, to any place or to some.
const fn never_sent(state: Delivery) -> Delivery {
    match state {
        Delivery::Waiting => Delivery::NotDelivered(None),
        Delivery::Partly(Rest::Waiting) => Delivery::Partly(Rest::Lost),
        Delivery::Sent
        | Delivery::Partly(Rest::NoAnswer | Rest::Lost)
        | Delivery::NoAnswer
        | Delivery::NotKnown
        | Delivery::NotDelivered(_) => state,
    }
}

/// The next state and the effect, or why not.
type Step = Result<(Removed, RemovedEffect), Refusal>;

impl Removed {
    /// The app as the window first shows it: the screen that says that the
    /// device was removed. Nothing was read.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            page: Page::Notice,
            me: None,
            contacts: Contacts::empty(),
            listed: false,
            chat: None,
            requests: StoredRequests::None,
            locking: false,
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

    /// What the main pane of the stored chats shows.
    #[must_use]
    pub fn pane(&self) -> Pane<'_> {
        if let Some(chat) = &self.chat
            && let Some(row) = self.row(chat.with)
        {
            return Pane::Chat(chat, row);
        }
        if !self.contacts.rows.is_empty() {
            return Pane::Pick;
        }
        let whole = self.listed && self.contacts.fault.is_none() && self.contacts.unreadable == 0;
        if whole { Pane::NoChats } else { Pane::Empty }
    }

    /// The stored messages of the open chat, oldest first, each own one with
    /// where it is. Nothing is sent from here: none was sent again, and one
    /// that still waits is not delivered.
    #[must_use]
    pub fn drawn(&self) -> Vec<Drawn<'_>> {
        let Some(chat) = &self.chat else {
            return Vec::new();
        };
        let mut drawn = drawn_of(chat.lines.values().collect(), |_| false);
        for one in &mut drawn {
            if let Some(Mark::Under(state)) = one.mark {
                one.mark = Some(Mark::Under(never_sent(state)));
            }
        }
        drawn
    }

    /// The row of `account`.
    fn row(&self, account: AccountKey) -> Option<&ContactLine> {
        self.contacts.rows.iter().find(|row| row.account == account)
    }

    /// The next state for `event`, or why the event is refused.
    fn step(&self, event: RemovedEvent) -> Step {
        if self.locking {
            return Self::closing(&event);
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
                let chat = self.chat.as_ref().ok_or(Refusal::Unexpected)?;
                let (next, older) = chat.asking_older()?;
                let effect = RemovedEffect::LoadPage {
                    with: chat.with,
                    older: Some(older),
                };
                Ok((self.with_chat(next), effect))
            }
            RemovedEvent::MoreTextPressed(message) => {
                let mut chat = self.chat.clone().ok_or(Refusal::Unexpected)?;
                let MessageKey::Stored(row) = message else {
                    return Err(Refusal::Unexpected);
                };
                let text = chat.line(row).ok_or(Refusal::Unexpected)?.text.clone();
                chat.cuts.more(message, text.as_text())?;
                Ok((self.with_chat(chat), RemovedEffect::None))
            }
            RemovedEvent::MorePressed => {
                let cursor = self.contacts.more.ok_or(Refusal::Unexpected)?;
                if self.contacts.loading {
                    return Err(Refusal::Busy);
                }
                Ok((
                    self.with_contacts(self.contacts.reading()),
                    RemovedEffect::LoadMore(cursor),
                ))
            }
            RemovedEvent::LockPressed => Ok((
                Self {
                    locking: true,
                    ..Self::new()
                },
                RemovedEffect::Lock,
            )),
            RemovedEvent::Opened {
                me,
                requests,
                contacts,
            } => {
                let mut next = self.with_contacts(self.first_page(contacts));
                next.me = me;
                next.requests = requests;
                next.listed = true;
                Ok((next, RemovedEffect::None))
            }
            RemovedEvent::ContactsLoaded(answer) => Ok((
                self.with_contacts(self.first_page(answer)),
                RemovedEffect::None,
            )),
            RemovedEvent::MoreLoaded(answer) => Ok(self.more_loaded(answer)),
            RemovedEvent::PageLoaded {
                with,
                older,
                answer,
            } => {
                let chat = self
                    .chat
                    .as_ref()
                    .filter(|chat| chat.with == with)
                    .ok_or(Refusal::Unexpected)?;
                // No message is followed: no node is asked, so its state stays as it was read.
                let (next, _) = chat.answered(older, answer)?;
                Ok((self.with_chat(next), RemovedEffect::None))
            }
            RemovedEvent::Locked => Err(Refusal::Unexpected),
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
            | RemovedEvent::ContactsLoaded(_)
            | RemovedEvent::MoreLoaded(_)
            | RemovedEvent::PageLoaded { .. } => Err(Refusal::Unexpected),
        }
    }

    /// The page of the stored chats. They are read when it opens for the first
    /// time, and again after a read that failed.
    fn read(&self) -> (Self, RemovedEffect) {
        let mut next = self.clone();
        next.page = Page::Reading;
        let known = self.listed && self.contacts.fault.is_none();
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
            && chat.fault.is_none()
        {
            return Ok((self.clone(), RemovedEffect::None));
        }
        Ok((
            self.with_chat(Conversation::new(account)),
            RemovedEffect::LoadPage {
                with: account,
                older: None,
            },
        ))
    }

    /// The contacts after a read of the first page.
    fn first_page(&self, answer: Result<ContactPage, ListFault>) -> Contacts {
        match answer {
            Ok(page) => Contacts::replaced(page, &[]),
            Err(fault) => self.contacts.failed(fault),
        }
    }

    /// The answer of the page after the rows. A list that changed is read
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

    /// This state with the contacts `contacts`.
    fn with_contacts(&self, contacts: Contacts) -> Self {
        Self {
            contacts,
            ..self.clone()
        }
    }

    /// This state with `chat` open.
    fn with_chat(&self, chat: Conversation) -> Self {
        Self {
            chat: Some(chat),
            ..self.clone()
        }
    }
}

impl Default for Removed {
    fn default() -> Self {
        Self::new()
    }
}
