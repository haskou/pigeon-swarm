// SPDX-License-Identifier: AGPL-3.0-only
//! The composer, and the own message until the answer of its send.
//!
//! - The own message shows at once on Enter, as a [`Pending`] row, in the order
//!   of the sends. The answer of its send drops it for the stored row; a newest
//!   page that shows the stored row before that answer hides it, so it never
//!   shows twice. A refused send turns it into a failed row that keeps its text
//!   and says why; nothing is dropped silently.
//! - The composer form is rebuilt only after a submit the model took: a message
//!   that arrives, a page read again, a delivery that changes or a send that
//!   fails never wipes half-typed text.
//! - Two refusals protect the person and ask the port for nothing: a verified
//!   contact whose keys changed (sending is paused), and a history this device
//!   cannot read (sending is off). A contact held with no card it issued is
//!   written to like any other.

use super::conversation::{Conversation, Gate};
use super::full::Full;
use super::{Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AccountKey, Direction, HistoryPosition, MAX_MESSAGE_BYTES, MessageText, SendFault,
};

/// The composer of the conversation with one contact. It holds no text but
/// `refill`: what is typed is read at the submit and nowhere before, so a
/// conversation opens with an empty composer. It takes the next message while
/// a send runs: the sends queue in the order they were typed.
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

impl Shell {
    /// The composer of the conversation with `with`.
    #[must_use]
    pub fn composer(&self, with: AccountKey) -> Composer {
        self.composers.get(&with).cloned().unwrap_or_default()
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
    pub(super) fn with_pending(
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

    /// Lets go of the pending row of `ticket` to `to`.
    pub(super) fn drop_pending(&mut self, to: AccountKey, ticket: SendTicket) {
        if let Some(rows) = self.pending.get_mut(&to) {
            rows.retain(|row| row.ticket != ticket);
            if rows.is_empty() {
                self.pending.remove(&to);
            }
        }
    }
}

/// The open conversation and the row of its contact, when it takes a
/// message now; else why not. The two refusals ask the port for nothing.
/// A send that runs does not keep the composer busy: the next one queues.
pub(super) fn writable(shell: &Shell) -> Result<(&Conversation, Composer), Refusal> {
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
