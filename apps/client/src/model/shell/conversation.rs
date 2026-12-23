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
use super::contacts::heard_from;
use super::delivery::read_of;
use super::{LOCAL_KEPT, Main, Refusal, Shell, ShellEffect, Step, devices};
use crate::port::chat::{
    AccountKey, ContactLine, Direction, HistoryFault, HistoryPosition, HistorySlice, Line,
    MessageText, RowKey, Told, Trust,
};

/// One conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    /// The contact. Its row in the side column is the one source of its name,
    /// its trust and its route.
    pub with: AccountKey,
    /// The messages read from the history, by place.
    pub lines: BTreeMap<HistoryPosition, Line>,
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
    /// A verified contact whose keys changed: sending is paused.
    Paused,
    /// The history cannot be read on this device: sending is off.
    Off,
}

impl Conversation {
    /// The conversation with `with`, whose newest page is being read.
    #[must_use]
    pub const fn new(with: AccountKey) -> Self {
        Self {
            with,
            lines: BTreeMap::new(),
            loading_newest: true,
            loading_older: false,
            fault: None,
            warned: false,
            owed: Owed::Nothing,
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
    /// other reason.
    #[must_use]
    pub fn gate(&self, row: &ContactLine) -> Gate {
        if row.trust == Trust::KeysChangedVerified {
            Gate::Paused
        } else if self.fault == Some(HistoryFault::Damaged) {
            Gate::Off
        } else {
            Gate::Open
        }
    }

    /// The place of the newest message read.
    pub(super) fn newest(&self) -> Option<HistoryPosition> {
        self.lines.keys().next_back().copied()
    }

    /// Whether the newest page was read: it holds lines, or it was read and
    /// is empty. A conversation whose first page is still being read, or
    /// failed, has not.
    pub(super) fn read_newest(&self) -> bool {
        !self.lines.is_empty() || (!self.loading_newest && self.fault.is_none())
    }

    /// The message with the key `row`, when it is read.
    pub(super) fn line(&self, row: RowKey) -> Option<&Line> {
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
    /// the own messages of [`Conversation::take_slice`].
    pub(in crate::model) fn answered(
        &self,
        older: Option<HistoryPosition>,
        answer: Result<HistorySlice, HistoryFault>,
    ) -> (Self, Vec<RowKey>) {
        let mut next = self.clone();
        if older.is_some() {
            next.loading_older = false;
        } else {
            next.loading_newest = false;
        }
        let open = match answer {
            Ok(slice) => {
                next.fault = None;
                next.take_slice(slice)
            }
            Err(fault) => {
                next.fault = Some(fault);
                Vec::new()
            }
        };
        (next, open)
    }

    /// Takes the lines of `slice`. A reset slice replaces the lines: the
    /// places read before no longer hold. A message read before keeps its
    /// newer delivery state. Gives the own messages that were not read before
    /// and whose state can still change.
    pub(super) fn take_slice(&mut self, slice: HistorySlice) -> Vec<RowKey> {
        let last: BTreeMap<RowKey, Told> = self
            .lines
            .values()
            .filter_map(|line| Some((line.row, line.delivery?)))
            .collect();
        if slice.reset {
            self.lines.clear();
            self.loading_older = false;
        }
        let mut open = Vec::new();
        for mut line in slice.lines {
            if let Some(now) = line.delivery {
                if let Some(last) = last.get(&line.row) {
                    line.delivery = Some(last.newest(now));
                } else if now.open {
                    open.push(line.row);
                }
            }
            self.lines.insert(line.at, line);
        }
        open
    }
}

impl Shell {
    /// Whether the open conversation is with a contact held by username that
    /// has not written yet: the whole history was read and it holds no
    /// message from the contact, stored or not. The first message from the
    /// contact proves that it accepted, so the answer is `false` for good
    /// then. The route is not the test alone: a contact stays held after it
    /// accepted.
    #[must_use]
    pub fn awaits_answer(&self) -> bool {
        let Main::Conversation(chat) = &self.main else {
            return false;
        };
        let held = self.row(chat.with).is_some_and(ContactLine::is_held);
        let heard = chat
            .lines
            .values()
            .any(|line| line.direction == Direction::Received)
            || !self.local_of(chat.with).is_empty();
        held && chat.read_newest() && chat.older().is_none() && !heard
    }

    /// The messages of the conversation with `with` this device could not
    /// store, oldest first.
    #[must_use]
    pub fn local_of(&self, with: AccountKey) -> &[LocalLine] {
        self.local.get(&with).map_or(&[], Vec::as_slice)
    }

    /// This shell with `line` kept as the newest message of `with` this
    /// device could not store.
    pub(super) fn with_local(mut self, with: AccountKey, line: LocalLine) -> Self {
        let lines = self.local.entry(with).or_default();
        lines.push(line);
        let extra = lines.len().saturating_sub(LOCAL_KEPT);
        lines.drain(..extra);
        self
    }

    /// Forgets what the shell kept of the chat with `with`: the one place that
    /// says what goes with a deletion. The marks of the messages sent again and
    /// the lines of this session go with either. The typed text, in the box or
    /// on a pending row, goes with the contact only: it is not a part of the
    /// history. A deleted history leaves this chat marked as the one just
    /// deleted; a deleted contact clears that mark when it names this chat.
    pub(super) fn forget_chat(&mut self, with: AccountKey, scope: Forget) {
        self.sent_again.remove(&with);
        self.local.remove(&with);
        match scope {
            Forget::Contact => {
                self.composers.remove(&with);
                self.pending.remove(&with);
                if self.deleted == Some(with) {
                    self.deleted = None;
                }
            }
            Forget::History => self.deleted = Some(with),
        }
    }

    /// `true` while a dialog is open over the shell: the add flow, the
    /// deletion of a history or of a contact, the accept or the deletion of a
    /// message request, the alias of a contact, or a dialog of the settings
    /// ([`super::KeepPage::dialog_open`]): the confirmation of the retention,
    /// the question about a new node or a dialog of the own username.
    #[must_use]
    pub const fn dialog_open(&self) -> bool {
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
        (
            self.with_chat(Conversation::new(with)),
            ShellEffect::LoadPage { with, older: None },
        )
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
    let (mut next, open) = chat.answered(older, answer);
    if first && open.is_empty() {
        return Ok(devices::ask(shell.with_chat(next)));
    }
    if first {
        next.owed = Owed::Devices;
    }
    Ok((shell.with_chat(next), read_of(with, open)))
}

/// A message of `from` was stored: the open conversation of `from` reads
/// its newest page again; a sender the list does not hold reads the contacts.
/// The chats are read after either.
pub(super) fn received(shell: &Shell, from: AccountKey) -> (Shell, ShellEffect) {
    let shell = &shell.clone().chats_due();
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
    text: MessageText,
) -> (Shell, ShellEffect) {
    let next = shell.clone().with_local(from, LocalLine { text });
    heard_from(&next, from)
}
