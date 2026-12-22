// SPDX-License-Identifier: AGPL-3.0-only
//! The sends of this run: the answer of each, and its delivery state.
//!
//! - The state of a send lives in [`Shell::sends`], by contact and place, so it
//!   outlives a switch to another chat.
//! - A send stored at a place its answer could not say waits in
//!   [`Shell::unplaced`] until a page shows the row.

use std::collections::BTreeMap;

use super::conversation::{Conversation, LocalLine};
use super::pending::{Origin, SendTicket, writable};
use super::{Main, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AccountKey, Delivery, Direction, HistoryPosition, MessageText, SendFault, SendOutcome, SendRef,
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

    /// Gives each send of the contact of `chat` stored at a place its answer
    /// could not say the newest own row of `chat` that no send of this run
    /// holds, newest send to newest row. One send runs at a time, so the
    /// newest own rows are the rows those sends stored.
    pub(super) fn place_unplaced(&mut self, chat: &Conversation) {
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

/// `true` for a delivery state that no longer changes.
const fn is_final(state: Delivery) -> bool {
    matches!(state, Delivery::Sent | Delivery::NotDelivered(_))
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
