// SPDX-License-Identifier: AGPL-3.0-only
//! The line over the first new message of a chat.
//!
//! - Its place follows the number of the account library at the opening, before
//!   the chat is marked as shown. A message that comes later does not move it,
//!   and it goes when the chat is left.
//! - While the first new message is older than what was read, the line stands
//!   over the first message drawn and says how many are new.
//! - The number and the page are two reads. When they do not fit together there
//!   is no line: a wrong place is worse than none.

use super::{Conversation, Shell};
use crate::port::chat::{Direction, HistoryPosition};

/// The new messages a chat opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fresh {
    /// How many the account library counted; never 0.
    count: u64,
    /// The newest message at the opening.
    newest: HistoryPosition,
}

/// What the line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshWords {
    /// The new messages start here: this many of the contact are drawn under it.
    Here(u64),
    /// More are new than what was read: this many.
    Many(u64),
}

/// The line over the first new message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshLine {
    /// The message it stands over.
    pub over: HistoryPosition,
    /// What it says.
    pub words: FreshWords,
}

impl Conversation {
    /// Where the line stands now.
    #[must_use]
    pub fn fresh_line(&self) -> Option<FreshLine> {
        let fresh = self.news.fresh?;
        let mut left = fresh.count;
        for line in self
            .lines
            .range(..=fresh.newest)
            .rev()
            .map(|(_, line)| line)
        {
            if line.direction == Direction::Received {
                left = left.saturating_sub(1);
            }
            if left == 0 {
                return Some(FreshLine {
                    over: line.at,
                    words: FreshWords::Here(self.received_from(line.at)),
                });
            }
        }
        // The whole history has fewer: the two reads do not fit.
        self.older()?;
        Some(FreshLine {
            over: *self.lines.keys().next()?,
            words: FreshWords::Many(fresh.count),
        })
    }

    /// How many messages of the contact are drawn from `first` on.
    fn received_from(&self, first: HistoryPosition) -> u64 {
        let received = self
            .lines
            .range(first..)
            .filter(|(_, line)| line.direction == Direction::Received && self.draws(line))
            .count();
        u64::try_from(received).unwrap_or(u64::MAX)
    }
}

impl Shell {
    /// The new messages the chat `chat`, whose newest page was just read, opens
    /// with: none when the row of the list names another newest message.
    pub(super) fn fresh_of(&self, chat: &Conversation) -> Option<Fresh> {
        let count = self.unread(chat.with);
        let (newest, line) = chat.lines.last_key_value()?;
        let last = self.chats.last(chat.with)?;
        let fits = last.time_ms == line.time_ms
            && last.direction == line.direction
            && line.text.as_text().starts_with(last.preview.as_text());
        (count > 0 && fits).then_some(Fresh {
            count,
            newest: *newest,
        })
    }
}
