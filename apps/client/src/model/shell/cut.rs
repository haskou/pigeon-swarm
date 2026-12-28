// SPDX-License-Identifier: AGPL-3.0-only
//! How much of each long message is drawn, and what the page says of the last
//! press on "Show more of it".
//!
//! A message starts at one piece ([`crate::text::cut`]) and each press adds
//! one. What is kept here is how many pieces, never a text. It goes with the
//! conversation, so a chat that is opened again, or unlocked, is cut again.

use std::collections::BTreeMap;

use super::requests::Chosen;
use super::{Main, Refusal, SendTicket, Shell, ShellEffect, Step};
use crate::port::chat::RowKey;
use crate::text::cut::cut;

/// Which message of the page: the same while the page changes around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MessageKey {
    /// A message of the history.
    Stored(RowKey),
    /// A message kept for this session only, by its number.
    Session(u64),
    /// An own message whose send did not answer yet, or was refused.
    Pending(SendTicket),
    /// An own message of an earlier run that was not sent.
    Unsent(RowKey),
    /// A message of the request on the page, by its place among them: they are
    /// oldest first, and a later one never takes the place of another.
    Request(usize),
}

/// The last press on "Show more of it".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The message.
    pub message: MessageKey,
    /// The press drew its last piece.
    pub whole: bool,
    /// The number of the press: two presses that say the same are told apart
    /// by it.
    pub press: u64,
}

/// How many pieces of each message are drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cuts {
    /// The messages that show more than one piece.
    pieces: BTreeMap<MessageKey, usize>,
    /// The last press, until the person does something else.
    last: Option<Opened>,
    /// The number of the last press.
    presses: u64,
}

impl Cuts {
    /// Every message at one piece.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pieces: BTreeMap::new(),
            last: None,
            presses: 0,
        }
    }

    /// How many pieces of `message` are drawn.
    #[must_use]
    pub fn pieces(&self, message: MessageKey) -> usize {
        self.pieces.get(&message).copied().unwrap_or(1)
    }

    /// The last press, while the page still says something of it.
    #[must_use]
    pub const fn last(&self) -> Option<Opened> {
        self.last
    }

    /// The number of the last press.
    #[must_use]
    pub const fn presses(&self) -> u64 {
        self.presses
    }

    /// Whether the last press drew the last piece of `message`. That piece
    /// takes the focus, for the button is gone.
    #[must_use]
    pub fn completed(&self, message: MessageKey) -> bool {
        self.last
            .is_some_and(|last| last.message == message && last.whole)
    }

    /// One more piece of `message`, whose whole text is `text`. Refused when
    /// all of it is drawn.
    pub(in crate::model) fn more(
        &mut self,
        message: MessageKey,
        text: &str,
    ) -> Result<(), Refusal> {
        let drawn = self.pieces(message);
        if cut(text, drawn).whole {
            return Err(Refusal::Unexpected);
        }
        let wanted = drawn.saturating_add(1);
        self.pieces.insert(message, wanted);
        self.presses = self.presses.wrapping_add(1);
        self.last = Some(Opened {
            message,
            whole: cut(text, wanted).whole,
            press: self.presses,
        });
        Ok(())
    }

    /// The row of the own message `from` went, and it is drawn as `to` now: as
    /// much of it is drawn as before. What was said of the row went with it.
    pub(super) fn carry(&mut self, from: MessageKey, to: MessageKey) {
        if let Some(pieces) = self.pieces.remove(&from) {
            self.pieces.insert(to, pieces);
        }
        if self.last.is_some_and(|last| last.message == from) {
            self.quiet();
        }
    }

    /// Only the messages that `stays` names are still in the chat: the pieces
    /// of the others go, and the page says nothing more of a press on one.
    pub(super) fn keep(&mut self, stays: impl Fn(MessageKey) -> bool) {
        self.pieces.retain(|message, _| stays(*message));
        if self.last.is_some_and(|last| !stays(last.message)) {
            self.quiet();
        }
    }

    /// The person did something else: the page says nothing of the last press.
    pub(in crate::model) const fn quiet(&mut self) {
        self.last = None;
    }
}

impl Default for Cuts {
    fn default() -> Self {
        Self::new()
    }
}

impl Shell {
    /// This shell after a press of the person that is not "Show more of it".
    pub(super) fn quiet(mut self) -> Self {
        self.cuts.quiet();
        if let Some(chat) = self.chat_mut() {
            chat.cuts.quiet();
            chat.news.spoken.quiet();
            chat.contact_devices.pressed();
        }
        if let Main::Contact(details) = &mut self.main {
            details.erased = false;
        }
        self.strangers.not_saved = false;
        // That the numbers of a message request match is said once.
        self.change_chosen(Chosen::quiet);
        self
    }
}

/// "Show more of it" under `message`: one more piece. The composer and the
/// history are not touched.
pub(super) fn more(shell: &Shell, message: MessageKey) -> Step {
    shell.no_dialog()?;
    let mut next = shell.clone().quiet();
    if let MessageKey::Session(number) = message
        && let Some(line) = shell.unnamed.iter().find(|line| line.number == number)
    {
        next.cuts.more(message, line.text.as_text())?;
        return Ok((next, ShellEffect::None));
    }
    if let MessageKey::Request(place) = message {
        let text = shell
            .chosen_request()
            .and_then(|chosen| chosen.text(place))
            .ok_or(Refusal::Unexpected)?;
        let mut grown = Ok(());
        next.change_chosen(|chosen| grown = chosen.cuts.more(message, text.as_text()));
        return grown.map(|()| (next, ShellEffect::None));
    }
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    let text = match message {
        MessageKey::Request(_) => None,
        MessageKey::Stored(row) => chat.line(row).map(|line| &line.text),
        MessageKey::Session(number) => shell
            .local_of(chat.with)
            .iter()
            .find(|line| line.number == number)
            .map(|line| &line.text),
        MessageKey::Pending(ticket) => shell
            .pending_of(chat.with)
            .iter()
            .find(|row| row.ticket == ticket)
            .map(|row| &row.text),
        MessageKey::Unsent(row) => chat.unsent_text(row),
    }
    .ok_or(Refusal::Unexpected)?;
    if let Some(open) = next.chat_mut() {
        let before = open.cuts.pieces(message);
        open.cuts.more(message, text.as_text())?;
        open.grown_by_a_press(message, before);
    }
    Ok((next, ShellEffect::None))
}
