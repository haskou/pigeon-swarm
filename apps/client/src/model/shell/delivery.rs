// SPDX-License-Identifier: AGPL-3.0-only
//! An own message after its send: the answer of the send, where the message is,
//! what the view says of it, and "Try again".
//!
//! - The state of a message lives on its line, by the lasting key of the
//!   message, so a message of an earlier run has its state like any other. A
//!   finished send leaves nothing else behind: no text and no second list.
//! - A state that arrives late never replaces a newer one ([`Told::newest`]).
//! - "Try again" is under a message that no device is known to have, and only
//!   there. It goes once the new send is stored, and stays away while a send
//!   runs whose place in the chat is not known: its stored message could be the
//!   one that says so.
//! - Of the messages that are paused only the newest one is loud and says what to
//!   do: the reason is one for the whole chat.

use std::collections::BTreeMap;

use super::conversation::{Conversation, Owed};
use super::pending::{Origin, SendTicket, writable};
use super::{MessageKey, Refusal, Shell, ShellEffect, Step, Stored, devices};
use crate::port::chat::{
    AccountKey, Delivery, Direction, HistoryPosition, Line, RowKey, SendFault, SendOutcome, Told,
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

/// A stored message as the view draws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drawn<'a> {
    /// The message.
    pub line: &'a Line,
    /// What the view says of it.
    pub mark: Option<Mark>,
    /// It offers no "Try again" now.
    pub retrying: bool,
    /// Its place among the paused ones of the chat.
    pub paused: PausedPlace,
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

/// The messages `lines`, oldest first, as the view draws them. `retrying` says
/// whether an own message offers no "Try again" now.
pub(in crate::model) fn drawn_of(
    lines: Vec<&Line>,
    retrying: impl Fn(&Line) -> bool,
) -> Vec<Drawn<'_>> {
    let marks = marks_of(&lines);
    let paused = |line: &&&Line| line.direction == Direction::Sent && state_of(line).is_paused();
    let newest_paused = lines.iter().rfind(paused).map(|line| line.at);
    lines
        .into_iter()
        .map(|line| Drawn {
            line,
            mark: marks.get(&line.at).copied(),
            retrying: line.direction == Direction::Sent && retrying(line),
            paused: if newest_paused == Some(line.at) {
                PausedPlace::Newest
            } else {
                PausedPlace::Other
            },
        })
        .collect()
}

impl Shell {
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
        drawn_of(lines, |line| self.retrying(chat.with, line.row))
    }

    /// Whether the own message `row` to `with` offers no "Try again" now. It was
    /// sent again in this run: a new send of its text is pending, was refused
    /// and offers its own "Try again", or is stored. Or a send runs that could
    /// be its own ([`Shell::sends_unplaced`]).
    #[must_use]
    pub fn retrying(&self, with: AccountKey, row: RowKey) -> bool {
        self.sends_unplaced(with)
            || self
                .sent_again
                .get(&with)
                .is_some_and(|rows| rows.contains(&row))
            || self
                .pending_of(with)
                .iter()
                .any(|pending| pending.source == Some(row))
    }
}

/// "Try again" under the message `row`: a new send of the text it is drawn
/// with, pending last. The message keeps its state; the composer is not
/// touched. Refused for a message that a device may have, and for one that was
/// sent again already.
pub(super) fn retry(shell: &Shell, row: RowKey) -> Step {
    let (chat, _) = writable(shell)?;
    let to = chat.with;
    let line = chat.line(row).ok_or(Refusal::Unexpected)?;
    let Delivery::NotDelivered(_) = state_of(line) else {
        return Err(Refusal::Unexpected);
    };
    if shell.retrying(to, row) {
        return Err(Refusal::Busy);
    }
    let text = line.text.clone();
    let mut next = shell.clone();
    let ticket = next.with_pending(to, &text, Origin::Retry, Some(row));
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

/// The answer of the send of `ticket` to `to`. A send that was stored gives
/// its pending row up for the line of the history, whatever conversation is
/// open now; when the page that came with the answer does not hold that line,
/// the newest page is read again. A refusal turns the pending row into a
/// failed row; a refusal no pending row waits for is refused.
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
    if let Some(source) = next.settle_pending(to, ticket, place) {
        next.sent_again.entry(to).or_default().insert(source);
    }
    let Some(mut chat) = next.chat().filter(|chat| chat.with == to).cloned() else {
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
    let effect = if !drawn && !chat.loading_newest {
        chat.loading_newest = true;
        ShellEffect::LoadPage {
            with: to,
            older: None,
        }
    } else {
        read_of(to, open)
    };
    (next.with_chat(chat), effect)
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
    row.failed = Some(fault);
    match fault {
        // The trust in the contact changed: the list says how.
        SendFault::Paused => Ok(next.reloading()),
        // No room: the text goes back into the box, with the way out.
        SendFault::ConversationFull | SendFault::HistoryFull => {
            Ok((next.keeping_the_text(to, ticket, fault), ShellEffect::None))
        }
        SendFault::RecordsDidNotCheck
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
        | SendFault::Unclassified => Ok((next, ShellEffect::None)),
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
    let Some(mut chat) = shell.chat().filter(|chat| chat.with == with).cloned() else {
        return shell.clone();
    };
    for line in chat.lines.values_mut() {
        if let Some((_, now)) = rows.iter().find(|(row, _)| *row == line.row) {
            line.delivery = Some(line.delivery.map_or(*now, |last| last.newest(*now)));
        }
    }
    shell.with_chat(chat)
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
    let next = told(shell, with, rows);
    let Some(mut chat) = next
        .chat()
        .filter(|chat| chat.with == with && chat.owed == Owed::Devices)
        .cloned()
    else {
        return (next, ShellEffect::None);
    };
    chat.owed = Owed::Nothing;
    devices::ask(next.with_chat(chat))
}
