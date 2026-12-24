// SPDX-License-Identifier: AGPL-3.0-only
//! What the status region of a chat says of a message that comes: one constant
//! text, at most once in [`SPOKEN_EVERY`].
//!
//! - A message of the contact is spoken of when it is drawn in the open chat.
//!   The ones that come before the time is over are spoken of once, at its end.
//! - The opening of the chat, an older page, an own message and the state of a
//!   delivery say nothing. Another chat and a message request draw nothing here.
//! - Nothing is said while a dialog or the settings lie over the chat, and what
//!   was said goes: a region that comes back with a text would say it again.
//! - It is a part of the open chat, so it ends with the chat and with the lock.

use std::time::Duration;

use super::{Conversation, Op, Refusal, Shell, ShellEffect, Step, Stored};
use crate::port::chat::{Direction, HistoryPosition};

/// The shortest time between two spoken texts about messages that come.
pub const SPOKEN_EVERY: Duration = Duration::from_secs(30);

/// What the region says of the messages that come to one chat.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spoken {
    /// The number of the text in the region: a text that repeats is told apart
    /// by it.
    said: Option<u64>,
    /// The number of the last text.
    count: u64,
    /// The wait that runs: nothing is said before it ends.
    wait: Option<Op>,
    /// A message was drawn while the wait ran.
    owed: bool,
}

impl Spoken {
    /// The number of the text the region holds now.
    #[must_use]
    pub const fn said(&self) -> Option<u64> {
        self.said
    }

    /// The region holds no text of this kind.
    pub(super) const fn quiet(&mut self) {
        self.said = None;
    }

    /// Says it, and starts the wait `op`.
    const fn say(&mut self, op: Op) {
        self.count = self.count.wrapping_add(1);
        self.said = Some(self.count);
        self.wait = Some(op);
        self.owed = false;
    }
}

/// The newest messages of a chat that are drawn: the place of the stored one,
/// and the number of the one of this session.
type Newest = (Option<HistoryPosition>, Option<u64>);

impl Shell {
    /// The wait of the open chat, which ends after [`SPOKEN_EVERY`].
    #[must_use]
    pub fn spoken_wait(&self) -> Option<Op> {
        self.chat().and_then(|chat| chat.news.spoken.wait)
    }

    /// Whether the open chat is what the person has in front: no dialog and no
    /// settings page lies over it.
    const fn is_in_front(&self) -> bool {
        self.settings.is_none() && !self.dialog_open()
    }

    fn newest_of(&self, chat: &Conversation) -> Newest {
        let session = self.drawn_local(chat).last().map(|line| line.number);
        (chat.newest_drawn(), session)
    }

    /// Whether `chat` draws a message of the contact after `newest`.
    fn draws_received_after(&self, chat: &Conversation, newest: Newest) -> bool {
        let (stored, session) = newest;
        let stored = chat
            .lines
            .values()
            .rev()
            .take_while(|line| stored.is_none_or(|stored| line.at > stored))
            .any(|line| line.direction == Direction::Received && chat.draws(line));
        stored || self.newest_of(chat).1 > session
    }

    /// This shell, just made from `before`, with the text about a message that
    /// came: said now, or owed to the wait that runs.
    pub(super) fn with_news_spoken(mut self, before: &Self) -> Self {
        if !self.is_in_front() {
            if let Some(chat) = self.chat_mut() {
                chat.news.spoken.quiet();
                chat.news.spoken.owed = false;
            }
            return self;
        }
        // While the chat opens, nothing that is drawn has just come.
        let Some(was) = before.chat().filter(|was| was.read == Stored::Read) else {
            return self;
        };
        let came = self
            .chat()
            .filter(|chat| chat.with == was.with && chat.opening == was.opening)
            .is_some_and(|chat| self.draws_received_after(chat, before.newest_of(was)));
        if !came {
            return self;
        }
        let op = self.spoken_wait().is_none().then(|| self.take_op());
        if let Some(chat) = self.chat_mut() {
            match op {
                Some(op) => chat.news.spoken.say(op),
                None => chat.news.spoken.owed = true,
            }
        }
        self
    }
}

/// The wait `op` is over: the messages that came in it are spoken of once. A
/// wait of a chat that was left is refused.
pub(super) fn waited(shell: &Shell, op: Op) -> Step {
    let mut next = shell.clone();
    let after = next.take_op();
    let chat = next
        .chat_mut()
        .filter(|chat| chat.news.spoken.wait == Some(op))
        .ok_or(Refusal::Unexpected)?;
    if chat.news.spoken.owed {
        chat.news.spoken.say(after);
    } else {
        chat.news.spoken.wait = None;
    }
    Ok((next, ShellEffect::None))
}
