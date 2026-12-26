// SPDX-License-Identifier: AGPL-3.0-only
//! What the library says of the two places the inbox is read from, and the state
//! of the link that this gives.
//!
//! A node can fail a read, and it can leave reads without an answer. The library
//! tells a failure at once, and of a silence how long it lasts over all windows
//! and reads, so nothing here holds a state or a clock.

use std::time::Duration;

use pigeon_sdk::SourceRead;

use crate::backend::chat::timing::SILENT_AFTER;
use crate::port::chat::LinkState;

/// What the last reads of the inbox came to, by the place that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::backend::chat) struct Sources {
    /// The mailbox. A round reads it first, except after some messages of it in a
    /// row.
    pub(in crate::backend::chat) mailbox: SourceRead,
    /// The queue for first messages. While the mailbox gives no answer it is read
    /// late or not at all, and keeps the state it had until then.
    pub(in crate::backend::chat) first_messages: SourceRead,
}

impl Sources {
    /// The state of the link. The mailbox decides first: what is said of the
    /// queue is old while the mailbox gives nothing.
    pub(in crate::backend::chat) const fn link(&self) -> LinkState {
        match (gives(&self.mailbox), gives(&self.first_messages)) {
            (Gives::Nothing, Gives::Nothing | Gives::Messages) => LinkState::Unreachable,
            (Gives::Messages, Gives::Nothing) => LinkState::Partly,
            (Gives::Messages, Gives::Messages) => LinkState::Connected,
        }
    }

    /// Whether the last read of the mailbox was answered. A silence that is still
    /// short is no answer.
    pub(in crate::backend::chat) const fn mailbox_answered(&self) -> bool {
        match self.mailbox {
            SourceRead::Answered => true,
            SourceRead::NotRead | SourceRead::NoAnswer { .. } | SourceRead::Failed(_) => false,
        }
    }

    /// Whether the last read of the mailbox failed. No other error of a window is
    /// one of the mailbox.
    pub(super) const fn mailbox_failed(&self) -> bool {
        match self.mailbox {
            SourceRead::Failed(_) => true,
            SourceRead::NotRead | SourceRead::Answered | SourceRead::NoAnswer { .. } => false,
        }
    }
}

/// What a source counts as.
#[derive(Clone, Copy)]
enum Gives {
    /// It hands over what it holds, as far as this device knows.
    Messages,
    /// It hands over nothing.
    Nothing,
}

/// What a source whose last read came to `read` counts as. Its silence counts as
/// a failure after [`SILENT_AFTER`]. A shorter one follows an answer, or the
/// start.
const fn gives(read: &SourceRead) -> Gives {
    match read {
        SourceRead::NotRead | SourceRead::Answered => Gives::Messages,
        SourceRead::NoAnswer { waited } if is_short(*waited) => Gives::Messages,
        SourceRead::NoAnswer { .. } | SourceRead::Failed(_) => Gives::Nothing,
    }
}

/// Whether a silence of `waited` is one the bar does not show yet.
const fn is_short(waited: Duration) -> bool {
    waited.as_nanos() <= SILENT_AFTER.as_nanos()
}

#[cfg(test)]
mod tests;
