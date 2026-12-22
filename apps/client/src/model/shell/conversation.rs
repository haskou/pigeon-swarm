// SPDX-License-Identifier: AGPL-3.0-only
//! One conversation with a contact: its history page by page, and what the
//! shell keeps for each contact across a switch of the conversation: the
//! delivery state of the sends of this run, the messages this session could
//! not store, and the composer.
//!
//! - The history is the one source of stored messages. Each row has its
//!   place, so a page read again, or read twice, shows each row once.
//! - The delivery state of a send lives in [`Shell::sends`], by contact and
//!   place, so it outlives a switch to another chat. A send stored at a place
//!   its answer could not say waits in [`Shell::unplaced`] until a page shows
//!   the row.
//! - The own message shows at once on Enter: a [`Pending`] row in
//!   [`Shell::pending`], by contact, in the order of the sends, kept across a
//!   switch of the conversation. The answer of its send, matched by its
//!   ticket (a number of this process only), drops it for the stored row; a
//!   newest page that shows the stored row before that answer hides it, so
//!   the message never shows twice. A refused send turns it into a failed
//!   row that keeps its text and says why; nothing is dropped silently.
//! - The composer of a contact lives in [`Shell::composers`]. It holds no
//!   text: what is typed is read at the submit and nowhere before, so a
//!   conversation always opens with an empty composer. It takes the next
//!   message while a send runs: the sends queue in the order they were typed.
//! - The composer form is rebuilt only after a submit the model took: a
//!   message that arrives, a page read again, a delivery that changes or a
//!   send that fails never wipes half-typed text.
//! - A dialog holds the whole screen: while one is open ([`Shell::dialog_open`])
//!   no message is sent, no send is retried and the open chat does not change,
//!   so the rule does not rest on the page behind the dialog being inert.
//! - Two refusals protect the person and ask the port for nothing: a
//!   verified contact whose keys changed (sending is paused), and a history
//!   this device cannot read (sending is off). A contact held with no card it
//!   issued is written to like any other.

use std::collections::BTreeMap;

use super::add::AddPhase;
use super::contacts::heard_from;
use super::details::Details;
use super::full::Full;
use super::{LOCAL_KEPT, Main, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AccountKey, ContactLine, Delivery, Direction, HistoryFault, HistoryPosition, HistorySlice,
    Line, MAX_MESSAGE_BYTES, MessageText, SendFault, SendOutcome, SendRef, Trust,
};

/// A send of this run, at its place in the history of its contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSend {
    /// The send, for its delivery events.
    pub send: SendRef,
    /// Where it is.
    pub delivery: Delivery,
    /// The text, for "Try again".
    pub text: MessageText,
}

/// The sends of this run: by contact, then by place in its history.
pub type Sends = BTreeMap<AccountKey, BTreeMap<HistoryPosition, RunSend>>;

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
}

/// A message this device could not store: shown for this session only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLine {
    /// Who wrote it.
    pub direction: Direction,
    /// The text.
    pub text: MessageText,
    /// For an own message: the send and where it is.
    pub delivery: Option<(SendRef, Delivery)>,
}

/// The composer of the conversation with one contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composer {
    /// Where it is.
    pub phase: ComposerPhase,
    /// The generation of its form: the form is drawn anew when it changes,
    /// empty, or with `refill` in it. A send refused for any reason but a full
    /// history keeps its text on its pending row, never in the form.
    pub form: u32,
    /// The text a send refused for want of room put back: the form starts
    /// with it, so it stays in the box until it is sent, even when the person
    /// leaves the chat and comes back.
    pub refill: Option<MessageText>,
}

/// An own message sent from this window: shown at once, until the answer of
/// its send or a newest page shows its stored row; or refused, and then kept
/// with its text and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The ticket of its send.
    pub ticket: SendTicket,
    /// What started it.
    pub origin: Origin,
    /// The text.
    pub text: MessageText,
    /// The newest place of the conversation when it was sent: its stored row
    /// comes after it.
    pub after: Option<HistoryPosition>,
    /// The conversation had read its newest page when it was sent, so
    /// `after` says where it ended. Else no row of a page is taken for its
    /// stored row: the answer of its send replaces it.
    pub known: bool,
    /// For a retry under a message that was not delivered: the place of that
    /// message.
    pub source: Option<HistoryPosition>,
    /// Why it was not sent; `None` while it runs.
    pub failed: Option<SendFault>,
}

impl Composer {
    /// A composer that takes a message, with its first form.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: ComposerPhase::Ready,
            form: 0,
            refill: None,
        }
    }
}

impl Default for Composer {
    fn default() -> Self {
        Self::new()
    }
}

/// The ticket of one send: the answer of a send is matched to its pending
/// row by it. A number of this process only: it never leaves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SendTicket(u64);

impl SendTicket {
    /// The ticket numbered `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// Its number.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Where the composer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposerPhase {
    /// It takes a message.
    Ready,
    /// The last text was refused before it was sent (too long); it takes a
    /// message again.
    Refused(SendFault),
    /// A send was refused because the history is full: the notice with the two
    /// ways out shows over the composer, which takes a message again.
    Full(Full),
}

/// What started a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The composer form.
    Typed,
    /// "Try again" under a message that was not delivered or not sent.
    Retry,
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
    fn newest(&self) -> Option<HistoryPosition> {
        self.lines.keys().next_back().copied()
    }

    /// Whether the newest page was read: it holds lines, or it was read and
    /// is empty. A conversation whose first page is still being read, or
    /// failed, has not.
    fn read_newest(&self) -> bool {
        !self.lines.is_empty() || (!self.loading_newest && self.fault.is_none())
    }

    /// The newest own message read.
    fn newest_own(&self) -> Option<HistoryPosition> {
        self.lines
            .values()
            .rev()
            .find(|line| line.direction == Direction::Sent)
            .map(|line| line.at)
    }

    /// This conversation with the lines of `slice`. A reset slice replaces
    /// the lines: the places read before no longer hold.
    fn with_slice(mut self, slice: HistorySlice) -> Self {
        if slice.reset {
            self.lines.clear();
            self.loading_older = false;
        }
        for line in slice.lines {
            self.lines.insert(line.at, line);
        }
        self
    }
}

impl Shell {
    /// The delivery line under the own message at `at` of the conversation
    /// with `with`: a message of this run that waits or was not delivered
    /// shows its state; "Sent" shows under the newest own message only, when
    /// it is a send of this run; a message of an earlier run shows none.
    #[must_use]
    pub fn delivery_at(&self, with: AccountKey, at: HistoryPosition) -> Option<Delivery> {
        let send = self.sends.get(&with)?.get(&at)?;
        match send.delivery {
            Delivery::Waiting | Delivery::NotDelivered(_) => Some(send.delivery),
            Delivery::Sent => {
                let Main::Conversation(chat) = &self.main else {
                    return None;
                };
                (chat.with == with && chat.newest_own() == Some(at)).then_some(Delivery::Sent)
            }
        }
    }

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
            || self
                .local_of(chat.with)
                .iter()
                .any(|line| line.direction == Direction::Received);
        held && chat.read_newest() && chat.older().is_none() && !heard
    }

    /// The composer of the conversation with `with`.
    #[must_use]
    pub fn composer(&self, with: AccountKey) -> Composer {
        self.composers.get(&with).cloned().unwrap_or_default()
    }

    /// The messages of the conversation with `with` this device could not
    /// store, oldest first.
    #[must_use]
    pub fn local_of(&self, with: AccountKey) -> &[LocalLine] {
        self.local.get(&with).map_or(&[], Vec::as_slice)
    }

    /// This shell with `line` kept as the newest message of `with` this
    /// device could not store.
    fn with_local(mut self, with: AccountKey, line: LocalLine) -> Self {
        let lines = self.local.entry(with).or_default();
        lines.push(line);
        let extra = lines.len().saturating_sub(LOCAL_KEPT);
        lines.drain(..extra);
        self
    }

    /// This shell with the next ticket taken; gives the ticket.
    fn take_ticket(&mut self) -> SendTicket {
        let ticket = SendTicket::new(self.next_ticket);
        self.next_ticket = self.next_ticket.wrapping_add(1);
        ticket
    }

    /// The pending rows of `with` that show, oldest first: every failed row,
    /// and every row that runs unless the open conversation of `with` shows
    /// its stored row already. That row is an own row after the place the
    /// conversation ended at when it was sent, with its text, that no send of
    /// this run and no older pending row holds. A row sent before the first
    /// page of its conversation was read has no such place: only the answer
    /// of its send replaces it.
    #[must_use]
    pub fn pending_shown(&self, with: AccountKey) -> Vec<&Pending> {
        let Some(pending) = self.pending.get(&with) else {
            return Vec::new();
        };
        let chat = self.chat().filter(|chat| chat.with == with);
        let held = self.sends.get(&with);
        let mut taken: Vec<HistoryPosition> = Vec::new();
        pending
            .iter()
            .filter(|row| {
                if row.failed.is_some() || !row.known {
                    return true;
                }
                let Some(chat) = chat else {
                    return true;
                };
                let stored = chat.lines.values().find(|line| {
                    line.direction == Direction::Sent
                        && row.after.is_none_or(|after| line.at > after)
                        && line.text == row.text
                        && !held.is_some_and(|sends| sends.contains_key(&line.at))
                        && !taken.contains(&line.at)
                });
                match stored {
                    Some(line) => {
                        taken.push(line.at);
                        false
                    }
                    None => true,
                }
            })
            .collect()
    }

    /// This shell with a pending row of `text` to `to` kept last, sent again
    /// from the message at `source` if any; gives the ticket of its send.
    fn with_pending(
        &mut self,
        to: AccountKey,
        text: &MessageText,
        origin: Origin,
        source: Option<HistoryPosition>,
    ) -> SendTicket {
        let ticket = self.take_ticket();
        let chat = self.chat().filter(|chat| chat.with == to);
        let after = chat.and_then(Conversation::newest);
        let known = chat.is_some_and(Conversation::read_newest);
        self.pending.entry(to).or_default().push(Pending {
            ticket,
            origin,
            text: text.clone(),
            after,
            known,
            source,
            failed: None,
        });
        ticket
    }

    /// Whether a retry of the own message at `at` of `with` is pending, or
    /// was refused and offers its own "Try again": the message itself then
    /// offers none.
    #[must_use]
    pub fn retrying(&self, with: AccountKey, at: HistoryPosition) -> bool {
        self.pending
            .get(&with)
            .is_some_and(|rows| rows.iter().any(|row| row.source == Some(at)))
    }

    /// `true` while a dialog is open over the shell: the add flow, the
    /// deletion of a history or of a contact, the alias of a contact, or a
    /// dialog of the settings ([`super::KeepPage::dialog_open`]): the
    /// confirmation of the retention or the question about a new node.
    #[must_use]
    pub const fn dialog_open(&self) -> bool {
        let in_settings = match &self.settings {
            Some(settings) => settings.dialog_open(&self.nodes),
            None => false,
        };
        self.add.is_some()
            || self.erase.is_some()
            || self.removal.is_some()
            || self.alias.is_some()
            || in_settings
    }

    /// Whether the person may act on a conversation now: not while a dialog
    /// is open.
    fn no_dialog(&self) -> Result<(), Refusal> {
        if self.dialog_open() {
            return Err(Refusal::Unexpected);
        }
        Ok(())
    }

    /// The open conversation.
    const fn chat(&self) -> Option<&Conversation> {
        match &self.main {
            Main::Conversation(chat) => Some(chat),
            Main::Home | Main::Contact(_) => None,
        }
    }

    /// This shell with `chat` in the main pane.
    fn with_chat(&self, chat: Conversation) -> Self {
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
        Main::Contact(_) | Main::Home | Main::Conversation(_) => Err(Refusal::Unexpected),
    }
}

/// "Chat details": the details of the contact of the conversation.
pub(super) fn details(shell: &Shell) -> Step {
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    Ok((
        Shell {
            main: Main::Contact(Details::of(chat.with)),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// "Show older messages".
pub(super) fn older(shell: &Shell) -> Step {
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    if chat.loading_older {
        return Err(Refusal::Busy);
    }
    let older = chat.older().ok_or(Refusal::Unexpected)?;
    let with = chat.with;
    let next = Conversation {
        loading_older: true,
        ..chat.clone()
    };
    Ok((
        shell.with_chat(next),
        ShellEffect::LoadPage {
            with,
            older: Some(older),
        },
    ))
}

/// The open conversation and the row of its contact, when it takes a
/// message now; else why not. The two refusals ask the port for nothing.
/// A send that runs does not keep the composer busy: the next one queues.
fn writable(shell: &Shell) -> Result<(&Conversation, Composer), Refusal> {
    shell.no_dialog()?;
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    let row = shell.row(chat.with).ok_or(Refusal::Unexpected)?;
    match chat.gate(row) {
        Gate::Open => {}
        Gate::Paused => return Err(Refusal::Paused),
        Gate::Off => return Err(Refusal::Off),
    }
    Ok((chat, shell.composer(chat.with)))
}

/// The composer form drawn for the contact `to`, with the text as typed. A
/// submit for a contact whose conversation is not the open one is refused,
/// whatever it carries: the text was typed for someone else. A text longer
/// than the account library sends, counted in UTF-8 bytes, is refused in the
/// composer and the typed text stays in the form.
pub(super) fn submit(shell: &Shell, to: AccountKey, text: &MessageText) -> Step {
    let (chat, composer) = writable(shell)?;
    if chat.with != to {
        return Err(Refusal::Unexpected);
    }
    if text.as_text().trim().is_empty() {
        return Err(Refusal::Empty);
    }
    let mut next = shell.clone();
    if text.as_text().len() > MAX_MESSAGE_BYTES {
        next.composers.insert(
            to,
            Composer {
                phase: ComposerPhase::Refused(SendFault::TooLong),
                ..composer
            },
        );
        return Ok((next, ShellEffect::None));
    }
    let ticket = next.with_pending(to, text, Origin::Typed, None);
    next.composers.insert(
        to,
        Composer {
            phase: ComposerPhase::Ready,
            form: composer.form.wrapping_add(1),
            refill: None,
        },
    );
    if next.deleted == Some(to) {
        next.deleted = None;
    }
    Ok((
        next,
        ShellEffect::Send {
            to,
            text: text.clone(),
            origin: Origin::Typed,
            ticket,
        },
    ))
}

/// "Try again" under the message at `at`: a new send of its text, pending
/// last. The row that failed keeps its state; the composer is not touched.
/// Refused while a retry of that message is pending or was refused.
pub(super) fn retry(shell: &Shell, at: HistoryPosition) -> Step {
    let (chat, _) = writable(shell)?;
    let send = shell
        .sends
        .get(&chat.with)
        .and_then(|sends| sends.get(&at))
        .ok_or(Refusal::Unexpected)?;
    let Delivery::NotDelivered(_) = send.delivery else {
        return Err(Refusal::Unexpected);
    };
    let to = chat.with;
    // One retry of a message at a time: a second press while it runs, or
    // after it was refused (its own row offers the next try), sends nothing.
    if shell.retrying(to, at) {
        return Err(Refusal::Busy);
    }
    let text = send.text.clone();
    let mut next = shell.clone();
    let ticket = next.with_pending(to, &text, Origin::Retry, Some(at));
    Ok((
        next,
        ShellEffect::Send {
            to,
            text,
            origin: Origin::Retry,
            ticket,
        },
    ))
}

/// "Try again" under the pending row of `ticket` that was refused: a new
/// send of its text, pending last; the failed row gives way to it.
pub(super) fn retry_pending(shell: &Shell, ticket: SendTicket) -> Step {
    let (chat, _) = writable(shell)?;
    let to = chat.with;
    let place = shell
        .pending
        .get(&to)
        .and_then(|rows| {
            rows.iter().position(|row| {
                row.ticket == ticket && row.failed.is_some_and(SendFault::retryable)
            })
        })
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    let Some(rows) = next.pending.get_mut(&to) else {
        return Err(Refusal::Unexpected);
    };
    let failed = rows.remove(place);
    let ticket = next.with_pending(to, &failed.text, Origin::Retry, failed.source);
    Ok((
        next,
        ShellEffect::Send {
            to,
            text: failed.text,
            origin: Origin::Retry,
            ticket,
        },
    ))
}

/// The answer of `page` for `with`, asked with `older`. Only the open
/// conversation of `with` takes it.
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
    let mut next = chat.clone();
    if older.is_some() {
        next.loading_older = false;
    } else {
        next.loading_newest = false;
    }
    let mut shell = shell.clone();
    match answer {
        Ok(slice) => {
            if slice.reset {
                shell.sends.remove(&with);
            }
            next.fault = None;
            next = next.with_slice(slice);
            if older.is_none() {
                shell.place_unplaced(&next);
            }
        }
        Err(fault) => next.fault = Some(fault),
    }
    Ok((shell.with_chat(next), ShellEffect::None))
}

impl Shell {
    /// Gives each send of the contact of `chat` stored at a place its answer
    /// could not say the newest own row of `chat` that no send of this run
    /// holds, newest send to newest row. One send runs at a time, so the
    /// newest own rows are the rows those sends stored.
    fn place_unplaced(&mut self, chat: &Conversation) {
        let Some(waiting) = self.unplaced.remove(&chat.with) else {
            return;
        };
        let sends = self.sends.entry(chat.with).or_default();
        let mut free = chat
            .lines
            .values()
            .rev()
            .filter(|line| line.direction == Direction::Sent && !sends.contains_key(&line.at))
            .map(|line| line.at)
            .collect::<Vec<_>>()
            .into_iter();
        let mut left = Vec::new();
        for run in waiting.into_iter().rev() {
            match free.next() {
                Some(at) => {
                    sends.insert(at, run);
                }
                None => left.push(run),
            }
        }
        if sends.is_empty() {
            self.sends.remove(&chat.with);
        }
        if !left.is_empty() {
            left.reverse();
            self.unplaced.insert(chat.with, left);
        }
    }
}

/// The answer of `send` of `text` to `to`, started with its ticket. A send
/// that went out is kept, whatever conversation is open now: at its place,
/// or as a line of this session when this device could not store it, or
/// until a page shows its row when the answer could not say where it was
/// stored; its pending row gives way. A refusal turns the pending row of
/// that ticket into a failed row; a refusal no pending row waits for is
/// refused.
pub(super) fn sent(
    shell: &Shell,
    to: AccountKey,
    text: MessageText,
    ticket: SendTicket,
    answer: Result<SendOutcome, SendFault>,
) -> Step {
    match answer {
        Ok(outcome) => {
            let mut next = shell.clone().with_room_made(Some(to));
            next.drop_pending(to, ticket);
            if outcome.slice.reset {
                next.sends.remove(&to);
            }
            let open = next.chat().filter(|chat| chat.with == to).cloned();
            let run = RunSend {
                send: outcome.send,
                delivery: outcome.delivery,
                text,
            };
            let mut unplaced = false;
            match (outcome.row, outcome.saved) {
                (Some(row), _) => {
                    next.sends.entry(to).or_default().insert(row, run);
                }
                (None, false) => {
                    next = next.with_local(
                        to,
                        LocalLine {
                            direction: Direction::Sent,
                            text: run.text,
                            delivery: Some((run.send, run.delivery)),
                        },
                    );
                }
                (None, true) => {
                    next.unplaced.entry(to).or_default().push(run);
                    unplaced = true;
                }
            }
            // A state that may still change is read once more: a delivery
            // event may have come before this answer. The page a send that
            // waits for its place asks for comes after that read.
            let mut effect = if is_final(outcome.delivery) {
                ShellEffect::None
            } else {
                ShellEffect::ReadDelivery(outcome.send)
            };
            if let Some(mut chat) = open {
                chat = chat.with_slice(outcome.slice);
                chat.warned |= outcome.warned;
                next.place_unplaced(&chat);
                if effect == ShellEffect::None
                    && unplaced
                    && next.unplaced.contains_key(&to)
                    && !chat.loading_newest
                {
                    chat.loading_newest = true;
                    effect = ShellEffect::LoadPage {
                        with: to,
                        older: None,
                    };
                }
                next = next.with_chat(chat);
            }
            Ok((next, effect))
        }
        Err(fault) => {
            let mut next = shell.clone();
            let row = next
                .pending
                .get_mut(&to)
                .and_then(|rows| {
                    rows.iter_mut()
                        .find(|row| row.ticket == ticket && row.failed.is_none())
                })
                .ok_or(Refusal::Unexpected)?;
            row.failed = Some(fault);
            match fault {
                // The trust or the route of the contact changed: the list
                // says how.
                SendFault::Paused => Ok(next.reloading()),
                // No room: the text goes back into the box, with the way out.
                SendFault::ConversationFull | SendFault::HistoryFull => {
                    Ok((next.keeping_the_text(to, ticket, fault), ShellEffect::None))
                }
                SendFault::RecordsDidNotCheck
                | SendFault::OwnAccount
                | SendFault::OutboxFull
                | SendFault::Unreachable
                | SendFault::Refused
                | SendFault::DeviceRemoved
                | SendFault::NotSent
                | SendFault::NotSaved
                | SendFault::TooLong
                | SendFault::Empty
                | SendFault::Busy
                | SendFault::Closed
                | SendFault::Unclassified => Ok((next, ShellEffect::None)),
            }
        }
    }
}

impl Shell {
    /// Lets go of the pending row of `ticket` to `to`.
    fn drop_pending(&mut self, to: AccountKey, ticket: SendTicket) {
        if let Some(rows) = self.pending.get_mut(&to) {
            rows.retain(|row| row.ticket != ticket);
            if rows.is_empty() {
                self.pending.remove(&to);
            }
        }
    }
}

/// `true` for a delivery state that no longer changes.
const fn is_final(state: Delivery) -> bool {
    matches!(state, Delivery::Sent | Delivery::NotDelivered(_))
}

/// A message of `from` was stored: the open conversation of `from` reads
/// its newest page again; a sender the list does not hold reads the list.
pub(super) fn received(shell: &Shell, from: AccountKey) -> (Shell, ShellEffect) {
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
    let next = shell.clone().with_local(
        from,
        LocalLine {
            direction: Direction::Received,
            text,
            delivery: None,
        },
    );
    heard_from(&next, from)
}

/// The send `send` is now `state`, in whatever conversation it was.
pub(super) fn delivery(shell: &Shell, send: SendRef, state: Delivery) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let runs = next
        .sends
        .values_mut()
        .flat_map(BTreeMap::values_mut)
        .chain(next.unplaced.values_mut().flatten());
    for run in runs {
        if run.send == send {
            run.delivery = state;
        }
    }
    for local in next.local.values_mut().flatten() {
        if let Some((sent, delivery)) = local.delivery.as_mut()
            && *sent == send
        {
            *delivery = state;
        }
    }
    (next, ShellEffect::None)
}

/// The answer of `delivery` for `send`, read after the answer of the send: it
/// catches a delivery event that came before that answer. A send that waits
/// for a page to show its row asks for that page next.
pub(super) fn delivery_read(
    shell: &Shell,
    send: SendRef,
    state: Option<Delivery>,
) -> (Shell, ShellEffect) {
    let (mut next, _) = match state {
        Some(state) => delivery(shell, send, state),
        None => (shell.clone(), ShellEffect::None),
    };
    let Some(mut chat) = next.chat().cloned() else {
        return (next, ShellEffect::None);
    };
    let waits = next
        .unplaced
        .get(&chat.with)
        .is_some_and(|runs| runs.iter().any(|run| run.send == send));
    if !waits || chat.loading_newest {
        return (next, ShellEffect::None);
    }
    chat.loading_newest = true;
    let with = chat.with;
    next = next.with_chat(chat);
    (next, ShellEffect::LoadPage { with, older: None })
}
