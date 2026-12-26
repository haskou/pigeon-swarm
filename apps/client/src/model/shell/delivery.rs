// SPDX-License-Identifier: AGPL-3.0-only
//! An own message after its send: the answer of the send, where the message is,
//! what the view says of it, and "Try again".
//!
//! - The state of a message lives on its line, by the lasting key of the
//!   message, so a message of an earlier run has its state like any other. A
//!   finished send leaves nothing else behind: no text and no second list.
//! - A state that arrives late never replaces a newer one ([`Told::newest`]).
//! - "Try again" is under a message that no device is known to have, and only
//!   there ([`offers_again`]). It stays away while a send runs whose place in the
//!   chat is not known: its stored message could be the one that says so.
//! - A second send is a new message for the library, so both stand in the chat.
//!   The older one says that the same text is below, and offers nothing. That is
//!   read from the messages themselves, by their texts and places: nothing is
//!   stored for it, and it is the same after a restart.
//! - While the contact has never written, only a few messages can go out. The
//!   newest one that waits says so for all of them.
//! - Of the messages that are paused only the newest one is loud and says what to
//!   do: the reason is one for the whole chat.

use std::collections::{BTreeMap, HashSet};

use super::conversation::{Conversation, Ends, Owed};
use super::pending::{Outgoing, SendTicket, TextOf, writable};
use super::{MessageKey, Refusal, Shell, ShellEffect, Step, Stored, devices};
use crate::port::chat::{
    AccountKey, Delivery, Direction, HistoryPosition, Line, MessageText, RowKey, SendFault,
    SendOutcome, Told,
};

/// What the view says of an own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// This state, on a line under the message.
    Under(Delivery),
    /// One line across the chat after the message: nothing is known of it nor
    /// of the own messages over it.
    NotKnownAbove,
}

/// The place of a message among the ones of its chat that are paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PausedPlace {
    /// It is the newest of them.
    Newest,
    /// It is an older one, or is not paused.
    Other,
}

/// What else the view says under an own message, for its place in the chat.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Beside {
    /// Nothing.
    #[default]
    Nothing,
    /// No device is known to have it, and another own message below has the same
    /// text: that one can be sent again, if any.
    SameTextBelow,
    /// It is the newest message that waits, and the contact has never written:
    /// only a few messages can go out until then.
    UntilAnswer,
}

/// Whether "Try again" can stand under a message in `state`: no device of the
/// contact is known to have it, and the app does not send it again by itself. One
/// that nobody confirmed may have arrived, and then arrives twice.
#[must_use]
pub const fn offers_again(state: Delivery) -> bool {
    match state {
        Delivery::NotDelivered | Delivery::Unconfirmed(_) | Delivery::NoAnswer => true,
        Delivery::Waiting
        | Delivery::Paused
        | Delivery::Sent
        | Delivery::Partly(_)
        | Delivery::NotKnown => false,
    }
}

/// A stored message as the view draws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drawn<'a> {
    /// The message.
    pub line: &'a Line,
    /// What the view says of it.
    pub mark: Option<Mark>,
    /// It offers no "Try again" now.
    pub no_retry: bool,
    /// Its place among the paused ones of the chat.
    pub paused: PausedPlace,
    /// What else is said under it.
    pub beside: Beside,
}

/// The state of an own message; one the runtime gave no state of is not known.
fn state_of(line: &Line) -> Delivery {
    line.delivery.map_or(Delivery::NotKnown, |told| told.state)
}

/// What the view says of each own message of `lines`, oldest first.
///
/// "Sent" shows under the newest one only. The messages nothing is known of
/// before the first one with another state share one line after the last of
/// them; the newest own message always has a line of its own.
fn marks_of(lines: &[&Line]) -> BTreeMap<HistoryPosition, Mark> {
    let own: Vec<(HistoryPosition, Delivery)> = lines
        .iter()
        .filter(|line| line.direction == Direction::Sent)
        .map(|line| (line.at, state_of(line)))
        .collect();
    let Some((&(newest, state), older)) = own.split_last() else {
        return BTreeMap::new();
    };
    let stretch = older
        .iter()
        .take_while(|(_, state)| *state == Delivery::NotKnown)
        .count();
    let mut marks: BTreeMap<HistoryPosition, Mark> = older
        .iter()
        .skip(stretch)
        .filter(|(_, state)| *state != Delivery::Sent)
        .map(|(at, state)| (*at, Mark::Under(*state)))
        .collect();
    if let Some((last, _)) = stretch.checked_sub(1).and_then(|rank| older.get(rank)) {
        marks.insert(*last, Mark::NotKnownAbove);
    }
    marks.insert(newest, Mark::Under(state));
    marks
}

/// The places of the own messages of `lines`, oldest first, in a state of
/// [`offers_again`] that have an own message with the same text below them: a later
/// one of `lines`, whatever its state, or one of `below`, the texts of the own rows
/// after them that wait or were refused.
///
/// Hide retry when a later outgoing message has identical text, even if it was
/// sent independently. This comparison does not establish that the earlier
/// message was retried.
fn rows_with_same_text_below<'a>(
    lines: &[&Line],
    below: impl Iterator<Item = &'a MessageText>,
) -> HashSet<HistoryPosition> {
    let mut texts: HashSet<&str> = HashSet::new();
    for text in below {
        texts.insert(text.as_text());
    }
    lines
        .iter()
        .rev()
        .filter(|line| line.direction == Direction::Sent)
        .filter(|line| !texts.insert(line.text.as_text()) && offers_again(state_of(line)))
        .map(|line| line.at)
        .collect()
}

/// The messages `lines`, oldest first, as the view draws them, over the own rows
/// with the texts `below`. `until_answer` says that only a few messages can go out
/// until the contact writes. `no_retry` says whether an own message offers no "Try
/// again" now, whatever the texts of the chat are.
pub(in crate::model) fn drawn_of<'a, 'b>(
    lines: Vec<&'a Line>,
    below: impl Iterator<Item = &'b MessageText>,
    until_answer: bool,
    no_retry: impl Fn(&Line) -> bool,
) -> Vec<Drawn<'a>> {
    let marks = marks_of(&lines);
    let same_text_below = rows_with_same_text_below(&lines, below);
    let waits =
        |line: &&&Line| line.direction == Direction::Sent && state_of(line) == Delivery::Waiting;
    let newest_waiting = lines
        .iter()
        .rfind(waits)
        .filter(|_| until_answer)
        .map(|line| line.at);
    let paused = |line: &&&Line| line.direction == Direction::Sent && state_of(line).is_paused();
    let newest_paused = lines.iter().rfind(paused).map(|line| line.at);
    lines
        .into_iter()
        .map(|line| Drawn {
            line,
            mark: marks.get(&line.at).copied(),
            no_retry: line.direction == Direction::Sent
                && (same_text_below.contains(&line.at) || no_retry(line)),
            beside: if same_text_below.contains(&line.at) {
                Beside::SameTextBelow
            } else if newest_waiting == Some(line.at) {
                Beside::UntilAnswer
            } else {
                Beside::Nothing
            },
            paused: if newest_paused == Some(line.at) {
                PausedPlace::Newest
            } else {
                PausedPlace::Other
            },
        })
        .collect()
}

impl Shell {
    /// This shell without the marks of the messages to `with` that were sent again
    /// in this run and have a read message with the same text below: from now on
    /// that text hides their button.
    ///
    /// Hide retry when a later outgoing message has identical text, even if it was
    /// sent independently. This comparison does not establish that the earlier
    /// message was retried.
    pub(super) fn without_shown_copies(mut self, with: AccountKey) -> Self {
        let Some(chat) = self.chat().filter(|chat| chat.with == with) else {
            return self;
        };
        let lines: Vec<&Line> = chat.lines.values().collect();
        let same_text_below = rows_with_same_text_below(&lines, std::iter::empty());
        let shown: HashSet<RowKey> = lines
            .iter()
            .filter(|line| same_text_below.contains(&line.at))
            .map(|line| line.row)
            .collect();
        if let Some(rows) = self.sent_again.get_mut(&with) {
            rows.retain(|row| !shown.contains(row));
            if rows.is_empty() {
                self.sent_again.remove(&with);
            }
        }
        self
    }

    /// The stored messages of `chat` the view draws, oldest first. The ones
    /// that wait for the end of the chat to be in view are left out, and so is
    /// the own message a running send has just stored: its pending row shows it
    /// until the send answers. It is the one the runtime marks, or any after the
    /// place the chat ended at when the person sent.
    #[must_use]
    pub fn drawn<'a>(&self, chat: &'a Conversation) -> Vec<Drawn<'a>> {
        let running = self.pending_of(chat.with).iter().find(|row| row.runs());
        let answers = |line: &Line| {
            line.direction == Direction::Sent
                && running.is_some_and(|row| {
                    line.sending || (row.known && row.after.is_none_or(|after| line.at > after))
                })
        };
        let lines = chat
            .lines
            .values()
            .filter(|line| chat.draws(line) && !answers(line))
            .collect();
        let pending = self.pending_of(chat.with).iter().map(|row| &row.text);
        let left = self.left_unsent(chat).texts.into_iter();
        let below = left.map(|unsent| &unsent.text).chain(pending);
        let retries = self.row(chat.with).is_some_and(|row| self.app_retries(row));
        drawn_of(lines, below, retries && self.awaits_answer(), |line| {
            self.no_retry(chat, line.row)
        })
    }

    /// Whether the own message `row` of `chat` offers no "Try again" now, whatever
    /// the texts below it are. It was sent again in this run: a new send of its
    /// text is pending, was refused and offers its own "Try again", or is stored,
    /// and its line may still be on its way. Or a send runs that could be its own
    /// ([`Shell::sends_unplaced`]), or one ended that could be
    /// ([`Ends::AfterThePage`]).
    fn no_retry(&self, chat: &Conversation, row: RowKey) -> bool {
        let with = chat.with;
        chat.ends == Ends::AfterThePage
            || self.sends_unplaced(with)
            || self
                .sent_again
                .get(&with)
                .is_some_and(|rows| rows.contains(&row))
            || self
                .pending_of(with)
                .iter()
                .any(|pending| pending.of == TextOf::Message(row))
    }
}

/// "Try again" under the message `row`: a new send of the text it is drawn
/// with, pending last. The text is in the history already, so nothing is stored
/// before the send. The message keeps its state; the composer is not
/// touched. Refused for a message in any state but the ones of [`offers_again`],
/// and for one that was sent again already or whose text stands below.
pub(super) fn retry(shell: &Shell, row: RowKey) -> Step {
    let (chat, _) = writable(shell)?;
    let to = chat.with;
    let line = chat.line(row).ok_or(Refusal::Unexpected)?;
    if !offers_again(state_of(line)) {
        return Err(Refusal::Unexpected);
    }
    let drawn = shell.drawn(chat);
    let drawn = drawn.iter().find(|drawn| drawn.line.row == row);
    // One that is not drawn is the message of a send that runs.
    if drawn.is_none_or(|drawn| drawn.no_retry) {
        return Err(Refusal::Busy);
    }
    let text = line.text.clone();
    let mut next = shell.clone();
    let ticket = next.send_pending(to, text.clone(), TextOf::Message(row));
    let what = Outgoing::Again(text);
    Ok((next, ShellEffect::Send { to, what, ticket }))
}

/// The answer of the send of `ticket` to `to`. A send that was stored gives
/// its pending row up for the line of the history, whatever conversation is
/// open now; when the page that came with the answer does not hold that line,
/// the newest page is read again. A refusal turns the pending row into a
/// failed row; a refusal no pending row waits for is refused. After one that does
/// not say whether the message went out the profile is read again.
pub(super) fn sent(
    shell: &Shell,
    to: AccountKey,
    ticket: SendTicket,
    answer: Result<SendOutcome, SendFault>,
) -> Step {
    match answer {
        Ok(outcome) => Ok(stored(shell, to, ticket, outcome)),
        Err(fault) => refused(shell, to, ticket, fault),
    }
}

/// The send of `ticket` to `to` came to `outcome`.
fn stored(
    shell: &Shell,
    to: AccountKey,
    ticket: SendTicket,
    outcome: SendOutcome,
) -> (Shell, ShellEffect) {
    let mut next = shell.clone().with_room_made(Some(to)).chats_due();
    let place = outcome
        .slice
        .lines
        .iter()
        .find(|line| line.row == outcome.row)
        .map(|line| line.at);
    if let Some(TextOf::Message(source)) = next.settle_pending(to, ticket, place) {
        next.sent_again.entry(to).or_default().insert(source);
    }
    // A read of the profile before the message was stored can still name it.
    next.forget_unsent(to, outcome.row);
    let Some(chat) = next.chat_mut().filter(|chat| chat.with == to) else {
        return (next, ShellEffect::None);
    };
    chat.cuts
        .carry(MessageKey::Pending(ticket), MessageKey::Stored(outcome.row));
    // Its message is no longer the one of a send that runs, also when the slice
    // does not bring it.
    chat.no_send_runs();
    let open = chat.take_slice(outcome.slice);
    chat.warned |= outcome.warned;
    let drawn = chat.line(outcome.row).is_some();
    if drawn {
        chat.read = Stored::Read;
    } else if chat.lines.is_empty() {
        // The chat holds the message just stored, so it is not empty.
        chat.read = Stored::Reading;
    }
    let effect = if drawn || chat.reads_newest() {
        read_of(to, open)
    } else {
        next.ask_page(None)
    };
    (next.without_shown_copies(to), effect)
}

/// The send of `ticket` to `to` was refused with `fault`.
fn refused(shell: &Shell, to: AccountKey, ticket: SendTicket, fault: SendFault) -> Step {
    let mut next = shell.clone();
    if let Some(chat) = next.chat_mut().filter(|chat| chat.with == to) {
        chat.no_send_runs();
    }
    let row = next
        .pending
        .get_mut(&to)
        .and_then(|rows| {
            rows.iter_mut()
                .find(|row| row.ticket == ticket && row.failed.is_none())
        })
        .ok_or(Refusal::Unexpected)?;
    row.refuse(fault);
    let unsent = row.unsent();
    match fault {
        // The trust in the contact changed: the list says how.
        SendFault::Paused | SendFault::KeysChanged => Ok(next.reloading()),
        // The profile says what became of it: the row goes.
        SendFault::NotThere => {
            if let Some(unsent) = unsent {
                next.forget_unsent(to, unsent);
            }
            Ok(next.chats_due().reading_again(to))
        }
        SendFault::NotSaved | SendFault::Closed if unsent.is_some() => {
            Ok(next.chats_due().reading_again(to))
        }
        // The ones for want of room put the text back into the box, with the way out:
        // `Full::of` says which.
        SendFault::ConversationFull
        | SendFault::HistoryFull
        | SendFault::NoInbox
        | SendFault::NotAccepted
        | SendFault::NotAContact
        | SendFault::NoDevice
        | SendFault::StoreFailed
        | SendFault::RecordsDidNotCheck
        | SendFault::OwnAccount
        | SendFault::OutboxFull
        | SendFault::TooManyUnconfirmed
        | SendFault::Unreachable
        | SendFault::Refused
        | SendFault::DeviceRemoved
        | SendFault::NotSent
        | SendFault::NotSaved
        | SendFault::TooLong
        | SendFault::Empty
        | SendFault::Busy
        | SendFault::Closed
        | SendFault::Unclassified => {
            Ok((next.keeping_the_text(to, ticket, fault), ShellEffect::None))
        }
    }
}

/// The read of the messages `rows` to `with`, which came into view while
/// their state can still change: an event about one of them may have come
/// before its line. No row, no read.
pub(super) fn read_of(with: AccountKey, rows: Vec<RowKey>) -> ShellEffect {
    if rows.is_empty() {
        ShellEffect::None
    } else {
        ShellEffect::ReadDelivery { with, rows }
    }
}

/// The own messages `rows` to `with` are now as told. A message that is not
/// in view needs nothing: its page brings its state.
fn told(shell: &Shell, with: AccountKey, rows: &[(RowKey, Told)]) -> Shell {
    let mut next = shell.clone();
    let now_of = |line: &Line| rows.iter().find(|(row, _)| *row == line.row);
    let chat = next
        .chat_mut()
        .filter(|chat| chat.with == with && chat.lines.values().any(|line| now_of(line).is_some()));
    if let Some(chat) = chat {
        for line in chat.lines_mut().values_mut() {
            if let Some((_, now)) = now_of(line) {
                line.delivery = Some(line.delivery.map_or(*now, |last| last.newest(*now)));
            }
        }
    }
    next
}

/// The own message `row` to `with` changed its state. It can be the newest one
/// of its chat, whose row shows that state: the chats are read again.
pub(super) fn changed(
    shell: &Shell,
    with: AccountKey,
    row: RowKey,
    now: Told,
) -> (Shell, ShellEffect) {
    let next = told(shell, with, &[(row, now)]);
    let shown = next
        .chats
        .last(with)
        .is_some_and(|last| last.direction == Direction::Sent);
    let next = if shown { next.chats_due() } else { next };
    (next, ShellEffect::None)
}

/// The answer of `delivery` for messages to `with`. The own devices are read
/// after it when it was asked by the page that opened the conversation.
pub(super) fn read(
    shell: &Shell,
    with: AccountKey,
    rows: &[(RowKey, Told)],
) -> (Shell, ShellEffect) {
    let mut next = told(shell, with, rows);
    let Some(chat) = next
        .chat_mut()
        .filter(|chat| chat.with == with && chat.owed == Owed::Devices)
    else {
        return (next, ShellEffect::None);
    };
    chat.owed = Owed::Nothing;
    devices::ask(next)
}
