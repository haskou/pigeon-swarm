// SPDX-License-Identifier: AGPL-3.0-only
//! One conversation with a contact: how it opens, its history page by page,
//! the messages this session could not store, and what a deletion forgets.
//!
//! - The history is the one source of stored messages. Each row has its
//!   place, so a page read again, or read twice, shows each row once.
//! - A dialog holds the whole screen: while one is open ([`Shell::dialog_open`])
//!   no message is sent, no send is retried and the open chat does not change,
//!   so the rule does not rest on the page behind the dialog being inert.

use std::collections::BTreeMap;

use super::add::AddPhase;
use super::contact_devices::ContactDevices;
use super::contacts::heard_from;
use super::cut::Cuts;
use super::delivery::read_of;
use super::end::End;
use super::fresh::Fresh;
use super::spoken::Spoken;
use super::{
    Erase, LOCAL_KEPT, Main, MessageKey, Refusal, Removal, RequestAsk, Shell, ShellEffect, Step,
    Stored, devices,
};
use crate::port::chat::{
    AccountKey, ChatContact, ContactLine, Direction, HasWritten, HistoryFault, HistoryPosition,
    HistorySlice, Line, MessageText, NotSavedWhy, RowKey, Told, Trust, UnsentTexts,
};

/// One conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    /// The contact. Its row in the side column is the one source of its name,
    /// its trust and how it was added.
    pub with: AccountKey,
    /// The number of its opening: the same contact opened again has another.
    pub opening: u64,
    /// The messages read from the history, by place.
    pub lines: BTreeMap<HistoryPosition, Line>,
    /// Whether its newest page was read, so no message means that there is none.
    /// It counts as not read, again, while a message that was just stored has no
    /// line here.
    pub read: Stored,
    /// The newest page is being read.
    pub loading_newest: bool,
    /// An older page is being read.
    pub loading_older: bool,
    /// Why the last page was not read.
    pub fault: Option<HistoryFault>,
    /// A send of this conversation went ahead to keys that changed.
    pub warned: bool,
    /// What is read after the delivery states of its first page.
    pub owed: Owed,
    /// Whether its end is in view, and the messages that wait while it is not.
    pub end: End,
    /// How much of each long message is drawn.
    pub cuts: Cuts,
    /// What is known of its new messages. In a box: it is as large as all the
    /// rest, and most values of a [`Main`] have none.
    pub news: Box<News>,
    /// The generation of the composer form whose field the page said is not
    /// empty. It says nothing of any other form, and never what was typed.
    pub filled: Option<u32>,
    /// What was read of the contact with its newest page.
    pub contact: ContactRead,
    /// The lines about the devices of the contact. In a box, as the news are.
    pub contact_devices: Box<ContactDevices>,
    /// The messages of the chat that were not sent, as its newest page brought
    /// them.
    pub unsent: UnsentTexts,
    /// Whether the end of each of them is known.
    pub ends: Ends,
}

/// Whether the end of each message that was not sent is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    /// It is.
    Known,
    /// One is not there any more, or its send ended in a way that does not say
    /// whether it went out: it can be in the history. No message of the chat offers
    /// "Try again" until the newest page was read again, for its text could be the
    /// one of that message.
    AfterThePage,
}

/// What was read of the contact of an open chat, with the newest page of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContactRead {
    /// The last answer. `None` before a page came.
    answer: Option<ChatContact>,
    /// A message of the contact was stored since the chat opened.
    heard: bool,
}

impl ContactRead {
    /// The last answer; `None` before a page came.
    #[must_use]
    pub const fn answer(self) -> Option<ChatContact> {
        self.answer
    }

    /// Takes the answer `contact` of a page. A page that says nothing changes
    /// nothing, and one can have been read before a message that came since.
    fn take(&mut self, contact: Option<ChatContact>) {
        self.answer = contact.or(self.answer);
        if self.heard {
            self.heard();
        }
    }

    /// A message of the contact was stored: what was read is older.
    pub(super) fn heard(&mut self) {
        self.heard = true;
        self.answer = self.answer.map(ChatContact::after_a_message);
    }
}

/// What is known of the new messages of an open chat.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct News {
    /// The ones it opened with.
    pub fresh: Option<Fresh>,
    /// What is said of the ones that come.
    pub spoken: Spoken,
    /// The last message the chat was marked as shown up to.
    pub marked: Option<RowKey>,
    /// The last message the account library did not know when the chat was
    /// marked: its page was read again.
    pub unknown: Option<RowKey>,
}

/// A read that waits for the one in flight: one step asks the port once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    /// None.
    Nothing,
    /// The devices of this account.
    Devices,
}

/// A message of the contact this device could not store: shown for this
/// session only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLine {
    /// Its number among the messages kept for this session only.
    pub number: u64,
    /// The text.
    pub text: MessageText,
}

/// What was deleted, and so what the shell forgets of its chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Forget {
    /// The contact, and its history with it.
    Contact,
    /// The history only: the contact stays.
    History,
}

/// Whether the conversation takes a message at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// It does.
    Open,
    /// The keys of the contact changed and the library refuses to send: sending
    /// is paused.
    Paused,
    /// The history cannot be read on this device: sending is off.
    Off,
}

impl Conversation {
    /// The conversation with `with`, whose newest page is being read.
    #[must_use]
    pub fn new(with: AccountKey) -> Self {
        Self {
            with,
            opening: 0,
            lines: BTreeMap::new(),
            read: Stored::Reading,
            loading_newest: true,
            loading_older: false,
            fault: None,
            warned: false,
            owed: Owed::Nothing,
            end: End::new(),
            cuts: Cuts::new(),
            news: Box::default(),
            filled: None,
            contact: ContactRead::default(),
            contact_devices: Box::default(),
            unsent: UnsentTexts::default(),
            ends: Ends::Known,
        }
    }

    /// Where the next older page ends: the place of the oldest message read,
    /// when older ones exist.
    #[must_use]
    pub fn older(&self) -> Option<HistoryPosition> {
        self.lines
            .keys()
            .next()
            .copied()
            .filter(|oldest| oldest.value() > 0)
    }

    /// Whether the conversation with the contact of `row` takes a message.
    /// The pause of a verified contact whose keys changed wins over every
    /// other reason. A screen asks [`Shell::gate`], which knows a refused send.
    #[must_use]
    pub(super) fn gate(&self, row: &ContactLine) -> Gate {
        if row.trust == Trust::KeysChangedVerified {
            Gate::Paused
        } else if self.fault == Some(HistoryFault::Damaged) {
            Gate::Off
        } else {
            Gate::Open
        }
    }

    /// Whether the keys of the contact, trusted as `trust`, are marked as
    /// changed: by the account library, or by a send that went ahead to them.
    #[must_use]
    pub const fn keys_marked(&self, trust: Trust) -> bool {
        match trust {
            Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => true,
            Trust::Verified | Trust::NotVerified => self.warned,
        }
    }

    /// Whether its messages are being read for the first time.
    #[must_use]
    pub const fn is_reading(&self) -> bool {
        matches!(self.read, Stored::Reading) && self.fault.is_none()
    }

    /// Whether the history was read, so a chat with no message is empty.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        matches!(self.read, Stored::Read) && self.fault.is_none()
    }

    /// The place of the newest message read.
    pub(super) fn newest(&self) -> Option<HistoryPosition> {
        self.lines.keys().next_back().copied()
    }

    /// Whether the newest page is here: it holds lines, or it was read, is empty
    /// and is not being read again. Whether an empty chat may be called empty is
    /// [`Self::is_known`].
    pub(super) fn read_newest(&self) -> bool {
        !self.lines.is_empty() || (!self.loading_newest && self.fault.is_none())
    }

    /// The message with the key `row`, when it is read.
    pub(in crate::model) fn line(&self, row: RowKey) -> Option<&Line> {
        self.lines.values().find(|line| line.row == row)
    }

    /// This conversation while the page before its oldest message is read, and
    /// where that page ends. Refused while one is read, or without older
    /// messages.
    pub(in crate::model) fn asking_older(&self) -> Result<(Self, HistoryPosition), Refusal> {
        if self.loading_older {
            return Err(Refusal::Busy);
        }
        let older = self.older().ok_or(Refusal::Unexpected)?;
        let next = Self {
            loading_older: true,
            ..self.clone()
        };
        Ok((next, older))
    }

    /// This conversation with the answer of the page asked with `older`, and
    /// the own messages of [`Conversation::take_slice`]. An older page that this
    /// conversation did not ask for is refused: the opening before it asked, and
    /// its answer says nothing about the newest page.
    pub(in crate::model) fn answered(
        &self,
        older: Option<HistoryPosition>,
        answer: Result<HistorySlice, HistoryFault>,
    ) -> Result<(Self, Vec<RowKey>), Refusal> {
        if older.is_some() && !self.loading_older {
            return Err(Refusal::Unexpected);
        }
        let mut next = self.clone();
        if older.is_some() {
            next.loading_older = false;
        } else {
            next.loading_newest = false;
        }
        let open = match answer {
            Ok(slice) => {
                if older.is_none() {
                    next.ends = Ends::Known;
                }
                next.fault = None;
                next.read = Stored::Read;
                next.contact.take(slice.contact);
                next.take_slice(slice)
            }
            Err(fault) => {
                next.fault = Some(fault);
                Vec::new()
            }
        };
        Ok((next, open))
    }

    /// The send that ran ended, whatever it came to: no line is its own now.
    pub(super) fn no_send_runs(&mut self) {
        for line in self.lines.values_mut() {
            line.sending = false;
        }
    }

    /// Takes the lines of `slice`. A reset slice replaces the lines: the
    /// places read before no longer hold. A message read before keeps its
    /// newer delivery state, and is held once, at the place read last: its key
    /// names one element of the page. What was said of a message that a reset
    /// slice does not bring goes with it. Gives the own messages that were not
    /// read before and whose state can still change.
    pub(super) fn take_slice(&mut self, slice: HistorySlice) -> Vec<RowKey> {
        let last: BTreeMap<RowKey, Told> = self
            .lines
            .values()
            .filter_map(|line| Some((line.row, line.delivery?)))
            .collect();
        if let Some(unsent) = slice.unsent {
            self.unsent = unsent;
        }
        if slice.reset {
            self.lines.clear();
            self.loading_older = false;
            self.news.fresh = None;
            self.contact_devices.unplaced();
            self.forget_end();
        }
        let before = self.newest();
        let mut open = Vec::new();
        for mut line in slice.lines {
            if let Some(now) = line.delivery {
                if let Some(last) = last.get(&line.row) {
                    line.delivery = Some(last.newest(now));
                } else if now.open {
                    open.push(line.row);
                }
            }
            self.lines
                .retain(|at, held| held.row != line.row || *at == line.at);
            self.lines.insert(line.at, line);
        }
        if slice.reset {
            let lines = &self.lines;
            self.cuts.keep(|one| match one {
                MessageKey::Stored(row) => lines.values().any(|line| line.row == row),
                MessageKey::Session(_)
                | MessageKey::Pending(_)
                | MessageKey::Unsent(_)
                | MessageKey::Request(_) => true,
            });
        }
        if let Some(before) = before {
            self.grown_after(before);
        }
        open
    }
}

impl Shell {
    /// Whether the open conversation says that no message of the contact is on
    /// this device yet: the library says that none was stored since the contact
    /// was added, and no received message is on the screen. A message that could
    /// not be saved is there, and the library does not count it.
    #[must_use]
    pub fn awaits_answer(&self) -> bool {
        let Main::Conversation(chat) = &self.main else {
            return false;
        };
        let heard = chat
            .lines
            .values()
            .any(|line| line.direction == Direction::Received)
            || !self.local_of(chat.with).is_empty();
        self.facts(chat.with).has_written == HasWritten::NoneStored && chat.read_newest() && !heard
    }

    /// The messages of the conversation with `with` this device could not
    /// store, oldest first.
    #[must_use]
    pub fn local_of(&self, with: AccountKey) -> &[LocalLine] {
        self.local.get(&with).map_or(&[], Vec::as_slice)
    }

    /// Those of them that are drawn in the open conversation `chat`.
    #[must_use]
    pub fn drawn_local(&self, chat: &Conversation) -> &[LocalLine] {
        let lines = self.local_of(chat.with);
        let drawn = lines.partition_point(|line| chat.draws_session(line.number));
        lines.get(..drawn).unwrap_or(lines)
    }

    /// The number of the next message kept for this session only.
    pub(super) const fn take_local(&mut self) -> u64 {
        let number = self.next_local;
        self.next_local = self.next_local.wrapping_add(1);
        number
    }

    /// This shell with `text` kept as the newest message of `with` this
    /// device could not store.
    pub(super) fn with_local(mut self, with: AccountKey, text: MessageText) -> Self {
        let number = self.take_local();
        let lines = self.local.entry(with).or_default();
        lines.push(LocalLine { number, text });
        let extra = lines.len().saturating_sub(LOCAL_KEPT);
        let gone: Vec<u64> = lines.drain(..extra).map(|line| line.number).collect();
        if let Some(chat) = self.chat_mut().filter(|chat| chat.with == with) {
            chat.cuts
                .keep(|one| !matches!(one, MessageKey::Session(number) if gone.contains(&number)));
            chat.grown_by_session(number);
        }
        self
    }

    /// Forgets what the shell kept of the chat with `with`: the one place that
    /// says what goes with a deletion. The marks of the messages sent again, the
    /// lines of this session and the messages that were not sent go with either:
    /// the account library deleted their texts too. The text in the box goes with
    /// the contact only: it is not a part of the history, and after the history is
    /// gone it has no text in the profile behind it. The send of a message that was
    /// in the history goes on. A deleted history leaves this chat marked as the one just
    /// deleted; a deleted contact clears that mark when it names this chat.
    pub(super) fn forget_chat(&mut self, with: AccountKey, scope: Forget) {
        self.sent_again.remove(&with);
        self.local.remove(&with);
        self.marks.forget(with);
        self.unsaved.deleted(with);
        self.chats.unsent.retain(|row| row.account != with);
        match scope {
            Forget::Contact => {
                self.composers.remove(&with);
                self.pending.remove(&with);
                if self.deleted == Some(with) {
                    self.deleted = None;
                }
            }
            Forget::History => {
                self.deleted = Some(with);
                if let Some(composer) = self.composers.get_mut(&with) {
                    composer.unsent = None;
                }
                if let Some(rows) = self.pending.get_mut(&with) {
                    rows.retain(|row| row.runs() && row.unsent().is_none());
                    if rows.is_empty() {
                        self.pending.remove(&with);
                    }
                }
            }
        }
    }

    /// `true` while a dialog is open over the shell, by the one list of all of
    /// them: the add flow, the
    /// deletion of a history or of a contact, the accept or the deletion of a
    /// message request, the alias of a contact, or a dialog of the settings
    /// ([`super::KeepPage::dialog_open`]): the confirmation of the retention,
    /// a question of the Nodes page or a dialog of the own username.
    #[must_use]
    pub fn dialog_open(&self) -> bool {
        let in_settings = match &self.settings {
            Some(settings) => settings.dialog_open(&self.nodes, &self.username),
            None => false,
        };
        self.add.is_some()
            || self.erase.is_some()
            || self.removal.is_some()
            || self.request_ask.is_some()
            || self.alias.is_some()
            || in_settings
    }

    /// Whether no dialog and no page lies over the shell: the one rule that
    /// every press which opens a dialog or a page asks.
    pub(super) fn uncovered(&self) -> bool {
        self.settings.is_none() && !self.dialog_open()
    }

    /// Whether the open dialog says in words what it does: the add flow, the
    /// alias of a contact, and every question about one contact or one message
    /// request. The status region of the page is then its own, and
    /// nothing behind it has one.
    #[must_use]
    pub const fn dialog_speaks(&self) -> bool {
        self.add.is_some()
            || self.alias.is_some()
            || matches!(
                self.erase,
                Some(Erase::Asking { .. } | Erase::Deleting { .. })
            )
            || matches!(
                self.removal,
                Some(Removal::Asking { .. } | Removal::Deleting { .. })
            )
            || matches!(
                self.request_ask,
                Some(
                    RequestAsk::Accept { .. }
                        | RequestAsk::Accepting { .. }
                        | RequestAsk::Delete { .. }
                        | RequestAsk::Deleting { .. }
                )
            )
    }

    /// Whether the person may act on a conversation now: not while a dialog
    /// is open.
    pub(super) fn no_dialog(&self) -> Result<(), Refusal> {
        if self.dialog_open() {
            return Err(Refusal::Unexpected);
        }
        Ok(())
    }

    /// The open conversation.
    pub(super) const fn chat(&self) -> Option<&Conversation> {
        match &self.main {
            Main::Conversation(chat) => Some(chat),
            Main::Home | Main::Contact(_) | Main::Requests(_) => None,
        }
    }

    /// The open conversation, to change it.
    pub(super) const fn chat_mut(&mut self) -> Option<&mut Conversation> {
        match &mut self.main {
            Main::Conversation(chat) => Some(chat),
            Main::Home | Main::Contact(_) | Main::Requests(_) => None,
        }
    }

    /// This shell with `chat` in the main pane.
    pub(super) fn with_chat(&self, chat: Conversation) -> Self {
        Self {
            main: Main::Conversation(chat),
            ..self.clone()
        }
    }

    /// This shell with the conversation of `with` open and its newest page
    /// asked for.
    pub(super) fn opening(&self, with: AccountKey) -> (Self, ShellEffect) {
        let opening = self.openings.wrapping_add(1);
        // The form of a chat that is open already stays in the page, with what
        // is typed in it.
        let filled = self
            .chat()
            .filter(|chat| chat.with == with)
            .and_then(|chat| chat.filled);
        let mut next = self.with_chat(Conversation {
            opening,
            filled,
            contact_devices: Box::new(ContactDevices::of_an_opening()),
            ..Conversation::new(with)
        });
        next.openings = opening;
        next.unsaved.opened(with);
        (next, ShellEffect::LoadPage { with, older: None })
    }
}

/// The row of a contact in the side column: its conversation.
pub(super) fn open(shell: &Shell, account: AccountKey) -> Step {
    shell.no_dialog()?;
    if !shell.holds(account) {
        return Err(Refusal::Unexpected);
    }
    if shell.chat().is_some_and(|chat| chat.with == account) {
        return Ok((shell.clone(), ShellEffect::None));
    }
    Ok(shell.opening(account))
}

/// "Send a message", on the card of a contact just added or in the details.
/// A contact the port just added is a row until the list read after the add
/// comes back.
pub(super) fn send_message(shell: &Shell) -> Step {
    if let Some(flow) = &shell.add {
        let AddPhase::Added { added, .. } = &flow.phase else {
            return Err(Refusal::Unexpected);
        };
        let mut next = Shell {
            add: None,
            ..shell.clone()
        };
        if !next.holds(added.contact.account) {
            next.contacts.rows.push(added.contact.clone());
        }
        return Ok(next.opening(added.contact.account));
    }
    shell.no_dialog()?;
    match &shell.main {
        Main::Contact(details) if shell.holds(details.account) => {
            Ok(shell.opening(details.account))
        }
        Main::Contact(_) | Main::Home | Main::Conversation(_) | Main::Requests(_) => {
            Err(Refusal::Unexpected)
        }
    }
}

/// "Chat details": the details of the contact of the conversation.
pub(super) fn details(shell: &Shell) -> Step {
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    Ok(super::details::show(shell, chat.with))
}

/// "Show older messages".
pub(super) fn older(shell: &Shell) -> Step {
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    let (next, older) = chat.asking_older()?;
    let with = chat.with;
    Ok((
        shell.with_chat(next),
        ShellEffect::LoadPage {
            with,
            older: Some(older),
        },
    ))
}

/// The answer of `page` for `with`, asked with `older`. Only the open
/// conversation of `with` takes it. The state of each own message it brings
/// into view that can still change is read once more. The own devices are read
/// after the first page of a conversation that opened, and after each newest
/// page that comes to one that shows no message yet.
pub(super) fn page_loaded(
    shell: &Shell,
    with: AccountKey,
    older: Option<HistoryPosition>,
    answer: Result<HistorySlice, HistoryFault>,
) -> Step {
    let chat = shell
        .chat()
        .filter(|chat| chat.with == with)
        .ok_or(Refusal::Unexpected)?;
    let first = older.is_none() && !chat.read_newest();
    let (mut next, open) = chat.answered(older, answer)?;
    let shell = &match older {
        None if next.fault.is_none() => shell.clone().with_ends_known(with, &next.unsent.texts),
        None | Some(_) => shell.clone(),
    };
    if first {
        next.news.fresh = shell.fresh_of(&next);
    }
    if first && open.is_empty() {
        return Ok(devices::ask(
            shell.with_chat(next).without_shown_copies(with),
        ));
    }
    if first {
        next.owed = Owed::Devices;
    }
    let shell = shell.with_chat(next).without_shown_copies(with);
    Ok((shell, read_of(with, open)))
}

/// A message of `from` was stored: the open conversation of `from` reads
/// its newest page again; a sender the list does not hold reads the contacts.
/// The chats are read after either.
pub(super) fn received(shell: &Shell, from: AccountKey) -> (Shell, ShellEffect) {
    let shell = &shell.clone().heard(from).chats_due();
    if let Some(chat) = shell.chat().filter(|chat| chat.with == from) {
        let next = Conversation {
            loading_newest: true,
            ..chat.clone()
        };
        return (
            shell.with_chat(next),
            ShellEffect::LoadPage {
                with: from,
                older: None,
            },
        );
    }
    heard_from(shell, from)
}

/// A message of `from` this device could not store: kept for this session
/// with the other lines of `from`, whatever conversation is open, so it shows
/// when the conversation of `from` opens. A sender the list does not hold
/// reads the list.
pub(super) fn received_not_saved(
    shell: &Shell,
    from: AccountKey,
    why: NotSavedWhy,
    text: MessageText,
) -> (Shell, ShellEffect) {
    let next = shell.clone().with_local(from, text).with_unsaved(from, why);
    heard_from(&next, from)
}
