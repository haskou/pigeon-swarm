// SPDX-License-Identifier: AGPL-3.0-only
//! The composer, and the own message until the answer of its send.
//!
//! - On Enter the text goes to the profile first. Until the account library says
//!   that it is there it stays in the field, and the field takes no second press
//!   ([`ComposerPhase::Storing`]). A text that could not be stored stays there,
//!   and nothing is sent ([`ComposerPhase::NotStored`]).
//! - The own message shows as a [`Pending`] row once its text is stored, in the
//!   order of the sends. The answer of its send drops it for the stored message, and
//!   until then the stored message is not drawn ([`Shell::drawn`]), so it never
//!   shows twice. A refused send turns it into a failed row that keeps its text
//!   and says why; nothing is dropped silently. What becomes of such a text later
//!   is of [`super::unsent`].
//! - The composer form is rebuilt only once a text was stored: a message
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
    StoreFault, Trust,
};

/// The composer of the conversation with one contact. It holds no text but
/// `refill`: what is typed is read at the submit and nowhere before, so a
/// conversation opens with an empty composer. Before the submit the page says
/// only whether the field is empty ([`FieldWord`]). It takes the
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
    /// The text the form starts with, so it stays in the box until it is sent,
    /// even when the person leaves the chat and comes back: one that a send
    /// refused for want of room put back, one that is being stored, or one that
    /// could not be stored.
    pub refill: Option<MessageText>,
    /// The key of the text in the profile that the text in the box stands for:
    /// the one that was put back. The next text that is stored replaces it.
    pub unsent: Option<RowKey>,
}

/// What the page last said of the field of a composer form, with the generation
/// of that form. It says nothing of any other form, and never what was typed or
/// how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldWord {
    /// Nothing yet.
    Nothing,
    /// The field of this form holds something.
    Filled(u32),
    /// The field of this form is empty.
    Empty(u32),
}

impl FieldWord {
    /// Whether the field of the form `form` holds something; `None` when the
    /// page said nothing of that form.
    #[must_use]
    pub const fn is_filled(self, form: u32) -> Option<bool> {
        match self {
            Self::Filled(said) if said == form => Some(true),
            Self::Empty(said) if said == form => Some(false),
            Self::Nothing | Self::Filled(_) | Self::Empty(_) => None,
        }
    }
}

/// What stands on this device behind the row of an own message that has no
/// answer or was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextOf {
    /// Its text, in the profile, among the messages that were not sent.
    Unsent(RowKey),
    /// The message of the history that no device is known to have and that is
    /// sent again: its text is in the chat already.
    Message(RowKey),
}

/// What a send sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// The text typed in the composer form. It is stored first, in the place of
    /// the text `replaces`, and its answer is the one of the store.
    Typed {
        /// The text.
        text: MessageText,
        /// The text in the profile that it replaces.
        replaces: Option<RowKey>,
    },
    /// The text of a message that was not sent.
    Unsent(RowKey),
    /// The text of a message of the history, once more.
    Again(MessageText),
}

/// An own message sent from this window: shown at once, until the answer of
/// its send; or refused, and then kept with its text and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The ticket of its send.
    pub ticket: SendTicket,
    /// What stands behind it on this device.
    pub of: TextOf,
    /// The text.
    pub text: MessageText,
    /// The newest place of the conversation when it was sent, or the place of
    /// the message stored last since: its stored message comes after it.
    pub after: Option<HistoryPosition>,
    /// Whether `after` is known: the conversation had read its newest page
    /// when it was sent. Else its stored message is the one the runtime marks,
    /// and no own message of the chat offers "Try again" until the answer.
    pub known: bool,
    /// Why it was not sent; `None` while it runs.
    pub failed: Option<SendFault>,
    /// Its send ended in a way that did not say whether it went out. It stays so
    /// when a page of the profile names its text: that page can have been read
    /// before the send ended.
    pub doubt: bool,
}

impl Pending {
    /// Whether its send has no answer yet.
    #[must_use]
    pub const fn runs(&self) -> bool {
        self.failed.is_none()
    }

    /// Marks it as refused with `fault`.
    pub(super) const fn refuse(&mut self, fault: SendFault) {
        self.failed = Some(fault);
        self.doubt = !fault.nothing_went_out();
    }

    /// Whether its text is in the profile and nothing of it went out.
    #[must_use]
    pub fn was_not_sent(&self) -> bool {
        self.unsent().is_some() && self.failed.is_some_and(SendFault::nothing_went_out)
    }

    /// The key of its text in the profile, unless its text is the one of a stored
    /// message.
    #[must_use]
    pub const fn unsent(&self) -> Option<RowKey> {
        match self.of {
            TextOf::Unsent(row) => Some(row),
            TextOf::Message(_) => None,
        }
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
            unsent: None,
        }
    }

    /// Whether nobody knows if the text in its box is in the profile: it is being
    /// stored, or the answer did not say it.
    #[must_use]
    pub const fn is_unanswered(&self) -> bool {
        match self.phase {
            ComposerPhase::Storing(_) => true,
            ComposerPhase::NotStored(fault) => !fault.nothing_was_stored(),
            ComposerPhase::Ready | ComposerPhase::TooLong(_) | ComposerPhase::Full(_) => false,
        }
    }

    /// Whether its box holds a text that a lock drops. `filled` is what the page
    /// said of the form that is drawn now, and it decides: also a text that was
    /// put back and is in the profile can have been changed since. While the page
    /// said nothing (`None`), and for a chat that is not open, it is a text that is
    /// nowhere else on this device: one that could not be stored, or one put back
    /// whose text in the profile is gone.
    #[must_use]
    pub const fn holds_a_draft(&self, filled: Option<bool>) -> bool {
        match (self.phase, filled) {
            // The account library has the text, and did not say what it did.
            (ComposerPhase::Storing(_), _) => false,
            (
                ComposerPhase::NotStored(_)
                | ComposerPhase::Ready
                | ComposerPhase::TooLong(_)
                | ComposerPhase::Full(_),
                Some(filled),
            ) => filled,
            (ComposerPhase::NotStored(fault), None) => {
                fault.nothing_was_stored() && self.refill.is_some()
            }
            (ComposerPhase::Ready | ComposerPhase::TooLong(_) | ComposerPhase::Full(_), None) => {
                self.refill.is_some() && self.unsent.is_none()
            }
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

/// How many characters at the end of a text do not fit into a message: one at
/// least. It says something of a text that was not sent, so `Debug` prints no
/// number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Excess(u64);

impl Excess {
    /// The Unicode characters of `text` after the longest start of it that ends
    /// between two of them and has at most [`MAX_MESSAGE_BYTES`] bytes; `None` when
    /// the whole text fits.
    #[must_use]
    pub fn of(text: &MessageText) -> Option<Self> {
        let over = text
            .as_text()
            .char_indices()
            .filter(|(start, one)| start + one.len_utf8() > MAX_MESSAGE_BYTES)
            .count();
        (over > 0).then(|| Self(u64::try_from(over).unwrap_or(u64::MAX)))
    }

    /// The number.
    #[must_use]
    pub const fn characters(self) -> u64 {
        self.0
    }
}

impl std::fmt::Debug for Excess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Excess(..)")
    }
}

/// Where the composer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposerPhase {
    /// It takes a message.
    Ready,
    /// The text of the send with this ticket is being stored. It is in the box
    /// still, and the form takes no press.
    Storing(SendTicket),
    /// The last text could not be stored. It is in the box, nothing was sent, and
    /// it takes a message again.
    NotStored(StoreFault),
    /// The last text was too long, by so many characters. It is in the box, nothing
    /// was asked of the account library, and it takes a message again.
    TooLong(Excess),
    /// A send was refused because the history is full: the notice with the two
    /// ways out shows over the composer, which takes a message again.
    Full(Full),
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

    /// Keeps a pending row of `text`, the one of `of`, to `to` last, for a new
    /// send; gives its ticket.
    pub(super) fn send_pending(
        &mut self,
        to: AccountKey,
        text: MessageText,
        of: TextOf,
    ) -> SendTicket {
        let ticket = self.take_ticket();
        self.hold_pending(to, ticket, text, of);
        ticket
    }

    /// Keeps a pending row of `text`, the one of `of`, to `to` last, for the send
    /// of `ticket`.
    fn hold_pending(&mut self, to: AccountKey, ticket: SendTicket, text: MessageText, of: TextOf) {
        let chat = self.chat().filter(|chat| chat.with == to);
        let after = chat.and_then(Conversation::newest);
        let known = chat.is_some_and(Conversation::read_newest);
        if let Some(chat) = self.chat_mut().filter(|chat| chat.with == to) {
            chat.draw_for_a_send();
        }
        self.pending.entry(to).or_default().push(Pending {
            ticket,
            of,
            text,
            after,
            known,
            failed: None,
            doubt: false,
        });
    }

    /// Whether the field of the composer of `with` holds something typed, as the
    /// page said of the form it shows now. A chat that is not open has no field.
    pub(super) fn field_is_filled(&self, with: AccountKey) -> bool {
        let form = self.composer(with).form;
        self.chat()
            .is_some_and(|chat| chat.with == with && chat.field.is_filled(form) == Some(true))
    }

    /// Lets go of the pending row of `ticket` to `to`, whose message is stored
    /// at `place`, or at a place no page could say; gives what stood behind it.
    /// Sends are stored one after the other, so the stored message of every row
    /// left comes after `place`.
    pub(super) fn settle_pending(
        &mut self,
        to: AccountKey,
        ticket: SendTicket,
        place: Option<HistoryPosition>,
    ) -> Option<TextOf> {
        let rows = self.pending.get_mut(&to)?;
        let rank = rows.iter().position(|row| row.ticket == ticket)?;
        let of = rows.remove(rank).of;
        for row in rows.iter_mut() {
            row.after = row.after.max(place);
            row.known = place.is_some();
        }
        if rows.is_empty() {
            self.pending.remove(&to);
        }
        Some(of)
    }
}

/// The open conversation and its composer, when it takes a message now; else
/// why not. The two refusals ask the port for nothing.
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
    chat.field = if empty {
        FieldWord::Empty(form)
    } else {
        FieldWord::Filled(form)
    };
    Ok((next, ShellEffect::None))
}

/// The composer form drawn for the contact `to`, with the text as typed. A
/// submit for a contact whose conversation is not the open one is refused,
/// whatever it carries: the text was typed for someone else. A text longer
/// than the account library sends, counted in UTF-8 bytes, is refused in the
/// composer, which says how much of it does not fit, and the typed text stays in the
/// form. Any other is handed to the
/// port, which stores it first: until [`text_stored`] it stays in the box, and a
/// second submit is refused.
pub(super) fn submit(shell: &Shell, to: AccountKey, text: &MessageText) -> Step {
    let (chat, composer) = writable(shell)?;
    if chat.with != to {
        return Err(Refusal::Unexpected);
    }
    if text.as_text().trim().is_empty() {
        return Err(Refusal::Empty);
    }
    if matches!(composer.phase, ComposerPhase::Storing(_)) {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    if let Some(excess) = Excess::of(text) {
        next.composers.insert(
            to,
            Composer {
                phase: ComposerPhase::TooLong(excess),
                ..composer
            },
        );
        return Ok((next, ShellEffect::None));
    }
    let ticket = next.take_ticket();
    let replaces = composer.unsent;
    next.composers.insert(
        to,
        Composer {
            phase: ComposerPhase::Storing(ticket),
            refill: Some(text.clone()),
            ..composer
        },
    );
    if next.deleted == Some(to) {
        next.deleted = None;
    }
    let what = Outgoing::Typed {
        text: text.clone(),
        replaces,
    };
    Ok((next, ShellEffect::Send { to, what, ticket }))
}

/// The answer of the store of the text of `ticket` to `to`. A text that is in the
/// profile leaves the box and is a pending row, whose send has begun. One that is
/// not there stays in the box, with why; when the text it was to replace is a
/// message already, the chat is read again and shows it. A contact deleted
/// meanwhile has no composer: its answer is refused.
pub(super) fn text_stored(
    shell: &Shell,
    to: AccountKey,
    ticket: SendTicket,
    answer: Result<RowKey, StoreFault>,
) -> Step {
    let composer = shell
        .composers
        .get(&to)
        .filter(|composer| composer.phase == ComposerPhase::Storing(ticket))
        .cloned()
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    let after = match answer {
        Ok(row) => {
            let text = composer.refill.ok_or(Refusal::Unexpected)?;
            next.hold_pending(to, ticket, text, TextOf::Unsent(row));
            Composer {
                form: composer.form.wrapping_add(1),
                ..Composer::new()
            }
        }
        Err(StoreFault::NotThere) => Composer {
            phase: ComposerPhase::Ready,
            unsent: None,
            ..composer
        },
        Err(fault) => Composer {
            phase: ComposerPhase::NotStored(fault),
            ..composer
        },
    };
    next.composers.insert(to, after);
    if answer == Err(StoreFault::NotThere) {
        return Ok(next.reading_again(to));
    }
    Ok((next, ShellEffect::None))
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
                row.ticket == ticket
                    && row.failed.is_some_and(SendFault::retryable)
                    && !row.unsent().is_some_and(|row| shell.deletes(row))
            })
        })
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    let Some(rows) = next.pending.get_mut(&to) else {
        return Err(Refusal::Unexpected);
    };
    let failed = rows.remove(place);
    let what = match failed.of {
        TextOf::Unsent(row) => {
            next.not_deleted.remove(&row);
            Outgoing::Unsent(row)
        }
        TextOf::Message(_) => Outgoing::Again(failed.text.clone()),
    };
    let ticket = next.send_pending(to, failed.text, failed.of);
    Ok((next, ShellEffect::Send { to, what, ticket }))
}
