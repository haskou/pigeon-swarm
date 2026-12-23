// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the open chat: whether it is in view, the messages that wait
//! while it is not, and the hold of the view.
//!
//! - A web engine without scroll anchoring moves the page when a message is
//!   added under the one a person reads. So a message of the contact that comes
//!   while the end is out of view is kept, and drawn when the end is in view
//!   again. An own message is always drawn, and brings the ones that wait.
//! - A scroll box at its end follows it. So a press on "Show more of it" there,
//!   and the drawing of the messages that waited, hold the view: what they add
//!   goes under the text in view, and the end counts as out of view until the
//!   mark drawn with them answers.
//! - The page says one yes or no, for what its end mark was drawn with
//!   ([`EndPlace`]). An answer for another mark is dropped.

use std::collections::BTreeMap;

use super::{Conversation, MessageKey, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, Direction, HistoryPosition};

/// What the end mark of the page was drawn with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndPlace {
    /// The contact.
    pub with: AccountKey,
    /// The opening of the chat.
    pub opening: u64,
    /// The place of the newest stored message that is drawn.
    pub at: HistoryPosition,
    /// The number of the last press on "Show more of it" in this chat.
    pub press: u64,
    /// The number of the last time messages that waited were drawn, or the
    /// history was numbered anew.
    pub release: u64,
}

/// What was added under the text in view since the page holds the view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hold {
    /// The stored messages after this one.
    after: Option<HistoryPosition>,
    /// The messages of this session from this number on.
    session: Option<u64>,
    /// More of these messages: how many pieces each one had.
    pieces: BTreeMap<MessageKey, usize>,
}

/// What a hold says of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Growth {
    /// It is as it was.
    None,
    /// More of it is drawn.
    Pieces {
        /// How many pieces it had.
        before: usize,
    },
    /// It is new in the page.
    Whole,
}

impl Hold {
    /// What was added of `message`, which is stored at `at` if it is stored.
    #[must_use]
    pub fn growth(&self, message: MessageKey, at: Option<HistoryPosition>) -> Growth {
        let is_new = match message {
            MessageKey::Stored(_) => self.after.is_some_and(|after| at > Some(after)),
            MessageKey::Session(number) => self.session.is_some_and(|first| number >= first),
            MessageKey::Pending(_) => false,
        };
        if is_new {
            return Growth::Whole;
        }
        self.pieces
            .get(&message)
            .map_or(Growth::None, |before| Growth::Pieces { before: *before })
    }
}

/// What is known of the end of an open chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// The last answer of the page: the message its mark was drawn with, and
    /// whether the mark is in view.
    seen: Option<(HistoryPosition, bool)>,
    /// The stored messages after this one wait.
    after: Option<HistoryPosition>,
    /// The messages of this session from this number on wait.
    session: Option<u64>,
    /// What was added since the page holds the view: until the mark drawn with
    /// it answers.
    hold: Option<Hold>,
    /// The number of the last time messages that waited were drawn, or the
    /// history was numbered anew.
    releases: u64,
}

impl End {
    /// Nothing is known, and nothing waits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seen: None,
            after: None,
            session: None,
            hold: None,
            releases: 0,
        }
    }
}

impl Default for End {
    fn default() -> Self {
        Self::new()
    }
}

impl Conversation {
    /// Where the end mark of the page stands: absent while no stored message
    /// is drawn.
    #[must_use]
    pub fn end_place(&self) -> Option<EndPlace> {
        Some(EndPlace {
            with: self.with,
            opening: self.opening,
            at: self.newest_drawn()?,
            press: self.cuts.presses(),
            release: self.end.releases,
        })
    }

    /// What the page holds the view over; `None` while the view is free.
    #[must_use]
    pub const fn hold(&self) -> Option<&Hold> {
        self.end.hold.as_ref()
    }

    /// A press drew one more piece of `message`, which had `before`: at the end
    /// of the chat, the view does not follow it.
    pub(super) fn grown_by_a_press(&mut self, message: MessageKey, before: usize) {
        if matches!(self.end.seen, Some((_, true))) {
            self.end.seen = self.newest_drawn().map(|at| (at, false));
            self.end.hold = Some(Hold::default());
        }
        if let Some(hold) = &mut self.end.hold {
            hold.pieces.entry(message).or_insert(before);
        }
    }

    /// Whether the stored message at `at` is drawn.
    pub(super) fn draws(&self, at: HistoryPosition) -> bool {
        self.end.after.is_none_or(|after| at <= after)
    }

    /// Whether the message of this session numbered `number` is drawn.
    pub(super) fn draws_session(&self, number: u64) -> bool {
        self.end.session.is_none_or(|first| number < first)
    }

    /// The place of the newest stored message that is drawn.
    fn newest_drawn(&self) -> Option<HistoryPosition> {
        self.end.after.or_else(|| self.newest())
    }

    /// Every message is drawn, and the view is free.
    pub(super) fn draw_all(&mut self) {
        self.end.after = None;
        self.end.session = None;
        self.end.hold = None;
    }

    /// The end is in view: the messages that wait are drawn under the text in
    /// view, so the end is out of view until their mark says something else.
    fn release(&mut self) {
        let (after, session) = (self.end.after.take(), self.end.session.take());
        if after.is_none() && session.is_none() {
            return;
        }
        self.end.releases = self.end.releases.wrapping_add(1);
        self.end.seen = self.newest_drawn().map(|at| (at, false));
        self.end.hold = Some(Hold {
            after,
            session,
            pieces: BTreeMap::new(),
        });
    }

    /// The places of the messages changed: nothing said of the end holds. This
    /// counts as a release, so no mark is drawn twice with one place.
    pub(super) fn forget_end(&mut self) {
        self.end = End {
            releases: self.end.releases.wrapping_add(1),
            ..End::new()
        };
    }

    /// Messages were read into the lines, whose newest was `before`: the new
    /// ones of the contact wait while the end is out of view.
    pub(super) fn grown_after(&mut self, before: HistoryPosition) {
        let newer = || {
            self.lines
                .iter()
                .rev()
                .take_while(|(at, _)| **at > before)
                .map(|(_, line)| line.direction)
        };
        if newer().any(|direction| direction == Direction::Sent) {
            self.draw_all();
        } else if newer().next().is_some()
            && self.end.after.is_none()
            && self.end.seen == Some((before, false))
        {
            self.end.after = Some(before);
        }
    }

    /// The message of this session numbered `number` came: it waits while the
    /// end is out of view.
    pub(super) fn grown_by_session(&mut self, number: u64) {
        let out_of_view = self
            .newest_drawn()
            .is_some_and(|at| self.end.seen == Some((at, false)));
        if self.end.session.is_none() && out_of_view {
            self.end.session = Some(number);
        }
    }
}

/// The page says whether the end mark drawn with `place` is in view.
pub(super) fn seen(shell: &Shell, place: EndPlace, in_view: bool) -> Step {
    let mut next = shell.clone();
    let chat = next
        .chat_mut()
        .filter(|chat| chat.end_place() == Some(place))
        .ok_or(Refusal::Unexpected)?;
    chat.end.seen = Some((place.at, in_view));
    chat.end.hold = None;
    if in_view {
        chat.release();
    }
    Ok((next, ShellEffect::None))
}
