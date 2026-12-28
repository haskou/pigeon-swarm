// SPDX-License-Identifier: AGPL-3.0-only
//! The groups of a chat: messages in a row of one sender, and at which of them
//! the name, the avatar and the time are drawn.
//!
//! - Another sender, another day and a line of the app between two messages each
//!   end a group. No time that passes ends one.
//! - A message that has no time, for it was not sent or could not be stored, is
//!   of no group with one that has a time: the one time that is drawn would be
//!   missing. A message that is being sent gets its time in a moment, so it
//!   stays with the ones before it.
//! - A message whose name is not drawn still says it, with its time, to a screen
//!   reader.
//! - Messages that arrive between others can join or part them, so the name at a
//!   message beside them goes or comes and that message is lower or higher than
//!   it was. The hold of the view measures what was added
//!   ([`crate::components::hold`]), so it is told of that.

use super::contact_devices::Row;
use super::conversation::{PendingMark, RunPlace, Shown};
use crate::components::hold::{Added, NameMove};
use crate::model::shell::{Growth, Mark};
use crate::port::senders::SenderPlace;

/// How the sender of one message is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderLine {
    /// Over the text, with the avatar.
    Over,
    /// Under the text, with the avatar.
    Under,
    /// Not drawn: a screen reader says it.
    Spoken,
}

impl SenderLine {
    /// The class of the box of the message, beside the one of every message.
    pub const fn class(self) -> Option<&'static str> {
        match self {
            Self::Over => None,
            Self::Under => Some("tail"),
            Self::Spoken => Some("bare"),
        }
    }
}

/// What the groups say of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grouped {
    /// How its sender is drawn.
    pub sender: SenderLine,
    /// What the run of new messages that ends here did to the name at a message
    /// beside it.
    pub name: Option<NameMove>,
    /// Its drawn name is as high as the one that went or came beside this run.
    pub measured: Option<Added>,
}

/// A message of the list and its place in a run of new ones.
type Entry = (Shown, Option<RunPlace>);

/// What the groups of `rows` say of each row, with the sender at `place`; `None`
/// for a line of the app.
pub fn grouped(rows: &[Row<Entry>], place: SenderPlace) -> Vec<Option<Grouped>> {
    let mut groups: Vec<Option<Grouped>> = (0..rows.len())
        .map(|rank| {
            message_at(rows, rank)?;
            Some(Grouped {
                sender: sender_at(rows, rank, place),
                name: None,
                measured: None,
            })
        })
        .collect();
    for (run, first, last) in runs(rows) {
        let Some(moved) = moved_by(rows, first, last, place) else {
            continue;
        };
        if let Some(Some(end)) = groups.get_mut(last) {
            end.name = Some(moved.name);
        }
        if let Some(Some(drawn)) = groups.get_mut(moved.drawn_at) {
            drawn.measured = Some(run);
        }
    }
    groups
}

/// How the sender of the message at `rank` is drawn.
fn sender_at(rows: &[Row<Entry>], rank: usize, place: SenderPlace) -> SenderLine {
    let starts = || {
        !rank
            .checked_sub(1)
            .is_some_and(|before| joined(rows, before, rank))
    };
    match place {
        SenderPlace::Each => SenderLine::Over,
        SenderPlace::First if starts() => SenderLine::Over,
        SenderPlace::Last if !joined(rows, rank, rank + 1) => SenderLine::Under,
        SenderPlace::First | SenderPlace::Last => SenderLine::Spoken,
    }
}

/// The runs of new messages in `rows`: each with the ranks of its first and its
/// last message.
fn runs(rows: &[Row<Entry>]) -> Vec<(Added, usize, usize)> {
    let mut first = None;
    let mut runs = Vec::new();
    for rank in 0..rows.len() {
        let Some((_, Some(run))) = message_at(rows, rank) else {
            continue;
        };
        if run.first {
            first = Some(rank);
        }
        if let Some(first) = first.filter(|_| run.last) {
            runs.push((run.run, first, rank));
        }
    }
    runs
}

/// The name at a message beside a run, which went or came with the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Moved {
    name: NameMove,
    /// The message of its group that has the name drawn now.
    drawn_at: usize,
}

/// What the run from `first` to `last` did to the name at the message beside it:
/// the groups with the run are held against the ones without any new message.
///
/// With the name at the last message of a group, only the message before the run
/// can change; with the name at the first one, only the message after it.
fn moved_by(rows: &[Row<Entry>], first: usize, last: usize, place: SenderPlace) -> Option<Moved> {
    let (was, is, drawn_at) = match place {
        SenderPlace::Each => return None,
        SenderPlace::Last => {
            let before = first.checked_sub(1).filter(|rank| was_there(rows, *rank))?;
            let next = (first..rows.len()).find(|rank| !is_new(rows, *rank));
            let was = next.is_some_and(|next| joined(rows, before, next));
            let end = (before..rows.len()).find(|rank| !joined(rows, *rank, rank + 1))?;
            (was, joined(rows, before, first), end)
        }
        SenderPlace::First => {
            let after = Some(last + 1).filter(|rank| was_there(rows, *rank))?;
            let previous = (0..after).rfind(|rank| !is_new(rows, *rank));
            let was = previous.is_some_and(|previous| joined(rows, previous, after));
            let start = (1..=after)
                .rfind(|rank| !joined(rows, rank - 1, *rank))
                .unwrap_or(0);
            (was, joined(rows, last, after), start)
        }
    };
    let name = match (was, is) {
        (false, true) => NameMove::Gone,
        (true, false) => NameMove::Come,
        (false, false) | (true, true) => return None,
    };
    Some(Moved { name, drawn_at })
}

/// The message at `rank` of `rows`; `None` for a line of the app and past the
/// end.
fn message_at(rows: &[Row<Entry>], rank: usize) -> Option<&Entry> {
    match rows.get(rank)? {
        Row::Message(entry) => Some(entry),
        Row::Line(_) | Row::Unread => None,
    }
}

/// Whether a new message stands at `rank`.
fn is_new(rows: &[Row<Entry>], rank: usize) -> bool {
    message_at(rows, rank).is_some_and(|(one, _)| one.growth == Growth::Whole)
}

/// Whether a message that is not new stands at `rank`.
fn was_there(rows: &[Row<Entry>], rank: usize) -> bool {
    message_at(rows, rank).is_some_and(|(one, _)| one.growth != Growth::Whole)
}

/// Whether the message at `rank` and the one at `after`, with no other message
/// that counts between them, are of one group.
fn joined(rows: &[Row<Entry>], rank: usize, after: usize) -> bool {
    let (Some((one, _)), Some((next, _))) = (message_at(rows, rank), message_at(rows, after))
    else {
        return false;
    };
    one.direction == next.direction
        && is_timed(one) == is_timed(next)
        && !next.first_of_day
        && next.fresh.is_none()
        && one.mark != Some(Mark::NotKnownAbove)
}

/// Whether `one` has a time, or gets it as soon as its send ends.
fn is_timed(one: &Shown) -> bool {
    one.time_ms.is_some() || one.pending == Some(PendingMark::Sending)
}
