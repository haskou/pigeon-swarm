// SPDX-License-Identifier: AGPL-3.0-only
//! The composer, and the own message until the answer of its send.
//!
//! - The own message shows at once on Enter, as a [`Pending`] row, in the order
//!   of the sends. The answer of its send drops it for the stored message, and
//!   until then the stored message is not drawn ([`Shell::drawn`]), so it never
//!   shows twice. A refused send turns it into a failed row that keeps its text
//!   and says why; nothing is dropped silently.
//! - The composer form is rebuilt only after a submit the model took: a message
//!   that arrives, a page read again, a delivery that changes or a send that
//!   fails never wipes half-typed text. A text that goes back into the field
//!   (see [`super::full`]) needs a new form too, so it goes there only
//!   while the field is empty.
//! - Two refusals protect the person and ask the port for nothing: a verified
//!   contact whose keys changed (sending is paused), and a history this device
//!   cannot read (sending is off). A contact held with no card it issued is
//!   written to like any other.

use super::conversation::{Conversation, Gate};
use super::full::Full;
use super::{Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AccountKey, ContactLine, HistoryPosition, MAX_MESSAGE_BYTES, MessageText, RowKey, SendFault,
    Trust,
};

/// The composer of the conversation with one contact. It holds no text but
/// `refill`: what is typed is read at the submit and nowhere before, so a
/// conversation opens with an empty composer. Before the submit the page says
/// only whether the field is empty ([`Conversation::filled`]). It takes the
/// next message while a send runs: the sends queue in the order they were
/// typed.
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
/// its send; or refused, and then kept with its text and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The ticket of its send.
    pub ticket: SendTicket,
    /// What started it.
    pub origin: Origin,
    /// The text.
    pub text: MessageText,
    /// The newest place of the conversation when it was sent, or the place of
    /// the message stored last since: its stored message comes after it.
    pub after: Option<HistoryPosition>,
    /// Whether `after` is known: the conversation had read its newest page
    /// when it was sent. Else its stored message is the one the runtime marks,
    /// and no own message of the chat offers "Try again" until the answer.
    pub known: bool,
    /// For a retry under a message that was not delivered: that message.
    pub source: Option<RowKey>,
    /// Why it was not sent; `None` while it runs.
    pub failed: Option<SendFault>,
}

impl Pending {
    /// Whether its send has no answer yet.
    #[must_use]
    pub const fn runs(&self) -> bool {
        self.failed.is_none()
    }

    /// Whether its send runs and nobody knows where its message is in the chat.
    #[must_use]
    pub const fn is_unplaced(&self) -> bool {
        self.runs() && !self.known
    }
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

    /// The pending rows of `with`, in the order they are drawn: every one that
    /// runs or was refused.
    #[must_use]
    pub fn pending_of(&self, with: AccountKey) -> &[Pending] {
        self.pending.get(&with).map_or(&[], Vec::as_slice)
    }

    /// Whether a send to `with` runs whose message can be any own one of the
    /// chat. Then none offers "Try again": it could send the same text twice.
    #[must_use]
    pub fn sends_unplaced(&self, with: AccountKey) -> bool {
        self.pending_of(with).iter().any(Pending::is_unplaced)
    }

    /// Whether a send to the contact of `row` was refused for changed keys while
    /// the contact is not verified. The library refuses that only for a person who
    /// was never accepted: a warning is not enough then.
    #[must_use]
    pub fn refused_for_keys(&self, row: &ContactLine) -> bool {
        row.trust == Trust::KeysChangedNotVerified
            && self
                .pending_of(row.account)
                .iter()
                .any(|one| one.failed == Some(SendFault::Paused))
    }

    /// Whether `chat`, the conversation with the contact of `row`, takes a
    /// message.
    #[must_use]
    pub fn gate(&self, chat: &Conversation, row: &ContactLine) -> Gate {
        if self.refused_for_keys(row) {
            Gate::Paused
        } else {
            chat.gate(row)
        }
    }

    /// This shell with a pending row of `text` to `to` kept last, sent again
    /// from the message `source` if any; gives the ticket of its send.
    pub(super) fn with_pending(
        &mut self,
        to: AccountKey,
        text: &MessageText,
        origin: Origin,
        source: Option<RowKey>,
    ) -> SendTicket {
        let ticket = self.take_ticket();
        let chat = self.chat().filter(|chat| chat.with == to);
        let after = chat.and_then(Conversation::newest);
        let known = chat.is_some_and(Conversation::read_newest);
        if let Some(chat) = self.chat_mut().filter(|chat| chat.with == to) {
            chat.draw_for_a_send();
        }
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

    /// Whether the field of the composer of `with` holds something typed, as the
    /// page said of the form it shows now. A chat that is not open has no field.
    pub(super) fn field_is_filled(&self, with: AccountKey) -> bool {
        self.chat()
            .is_some_and(|chat| chat.with == with && chat.filled == Some(self.composer(with).form))
    }

    /// Lets go of the pending row of `ticket` to `to`, whose message is stored
    /// at `place`, or at a place no page could say; gives the message it was
    /// sent again from. Sends are stored one after the other, so the stored
    /// message of every row left comes after `place`.
    pub(super) fn settle_pending(
        &mut self,
        to: AccountKey,
        ticket: SendTicket,
        place: Option<HistoryPosition>,
    ) -> Option<RowKey> {
        let rows = self.pending.get_mut(&to)?;
        let rank = rows.iter().position(|row| row.ticket == ticket)?;
        let source = rows.remove(rank).source;
        for row in rows.iter_mut() {
            row.after = row.after.max(place);
            row.known = place.is_some();
        }
        if rows.is_empty() {
            self.pending.remove(&to);
        }
        source
    }
}

/// The open conversation and the row of its contact, when it takes a
/// message now; else why not. The two refusals ask the port for nothing.
/// A send that runs does not keep the composer busy: the next one queues.
pub(super) fn writable(shell: &Shell) -> Result<(&Conversation, Composer), Refusal> {
    shell.no_dialog()?;
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    let row = shell.row(chat.with).ok_or(Refusal::Unexpected)?;
    match shell.gate(chat, row) {
        Gate::Open => {}
        Gate::Paused => return Err(Refusal::Paused),
        Gate::Off => return Err(Refusal::Off),
    }
    Ok((chat, shell.composer(chat.with)))
}

/// The page says whether the field of the composer form drawn for `with` at the
/// generation `form` is empty. What it says of a form that is gone is dropped.
/// A dialog over the chat changes nothing: the field behind it keeps its text.
pub(super) fn field(shell: &Shell, with: AccountKey, form: u32, empty: bool) -> Step {
    let now = shell.composer(with).form;
    let mut next = shell.clone();
    let chat = next
        .chat_mut()
        .filter(|chat| chat.with == with && form == now)
        .ok_or(Refusal::Unexpected)?;
    chat.filled = (!empty).then_some(form);
    Ok((next, ShellEffect::None))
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
    if shell.sends_unplaced(to) {
        return Err(Refusal::Busy);
    }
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
