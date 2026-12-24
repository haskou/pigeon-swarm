// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the Nodes page that depend on a state of the model: the chip
//! of the entry node, the notices, and the help under the field.
//!
//! The words of a removal say only that the check at the next starts ends: the
//! node forgets nothing, and a contact may still have messages there.

use crate::model::first_run::strings::{Notice, Tone, node::Feedback, node::feedback};
use crate::model::shell::nodes::Check;
use crate::model::shell::strings::{Line, PersonNotice};
use crate::port::first_run::{NodeEntry, NodeRefusal, NotRemoved};
use crate::text::shell::nodes as key;
use crate::text::{Key, NoArgs};

/// The kind of chip an entry node wears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chip {
    /// The node answered with the id that was saved.
    Good,
    /// The node is being asked.
    Quiet,
    /// The node did not answer, or answered with another id.
    Bad,
}

/// The chip and its words for what asking the entry node found.
#[must_use]
pub const fn chip(check: &Check) -> (Chip, Key<NoArgs>) {
    match check {
        Check::Checking(_) => (Chip::Quiet, key::CHIP_CHECKING),
        Check::Answered => (Chip::Good, key::CHIP_CONNECTED),
        // The id that changed is a node that answered, with another id.
        Check::Different(_) | Check::NotAnswering(NodeRefusal::IdChanged) => {
            (Chip::Bad, key::CHIP_DIFFERENT)
        }
        Check::NotAnswering(_) => (Chip::Bad, key::CHIP_NOT_ANSWERING),
    }
}

/// The notice that says why the entry node did not answer. A node that
/// answered with another id has a notice of its own.
#[must_use]
pub const fn not_answering(check: &Check) -> Option<Notice> {
    match check {
        Check::Different(_) => Some(DIFFERENT),
        Check::NotAnswering(refusal) => match feedback(refusal) {
            Feedback::Notice(notice) => Some(notice),
            Feedback::Help(_) | Feedback::Sentence(_) => None,
        },
        Check::Checking(_) | Check::Answered => None,
    }
}

/// The node that answered with another id than the one that was saved.
pub const DIFFERENT: Notice = Notice::danger(key::DIFFERENT_TITLE, key::DIFFERENT_TEXT);

/// The banner of every screen while another node answers for the saved one:
/// its title names the name and port of the saved node.
pub const BANNER: PersonNotice = PersonNotice::new(
    Tone::Danger,
    Line::Named(key::BANNER_TITLE),
    Line::Plain(key::BANNER_TEXT),
);

/// The entry node is not shown: the account keeps one that could not be read.
/// The node step after an unlock says the same.
pub const UNREADABLE: Notice = Notice::danger(key::UNREADABLE_TITLE, key::UNREADABLE_TEXT);

/// The node was saved.
pub const SAVED: Notice = Notice::info(key::SAVED_TITLE, key::SAVED_TEXT);

/// A saved node was removed: the sentence names its name and port.
pub const REMOVED: PersonNotice = PersonNotice::new(
    Tone::Info,
    Line::Plain(key::REMOVED_TITLE),
    Line::Named(key::REMOVED_TEXT),
);

/// Why a saved node was not removed. Only a write that failed names the profile
/// folder.
#[must_use]
pub const fn not_removed(why: NotRemoved) -> Notice {
    let text = match why {
        NotRemoved::NotWritten => key::NOT_REMOVED_TEXT,
        NotRemoved::Refused => key::NOT_REMOVED_REFUSED_TEXT,
    };
    Notice::danger(key::NOT_REMOVED_TITLE, text)
}

/// What a refusal of a node says on this page. `can_remove` is whether the list
/// has a node that can be removed: a full list then says how to make room.
#[must_use]
pub const fn refused(refusal: &NodeRefusal, can_remove: bool) -> Feedback {
    if can_remove && matches!(refusal, NodeRefusal::ListFull) {
        Feedback::Notice(Notice::warn(key::FULL_TITLE, key::FULL_TEXT))
    } else {
        feedback(refusal)
    }
}

/// The page keeps the current node while the new one is not saved.
pub const STAYING: Notice = Notice::info(key::STAYING_TITLE, key::STAYING_TEXT);

/// The node is being asked.
pub const CHECKING: Notice = Notice::info(key::CHECKING_TITLE, key::CHECKING_TEXT);

/// What switching nodes means for the messages that are on their way.
pub const OLD_MESSAGES: Notice = Notice::warn(key::OLD_MESSAGES_TITLE, key::OLD_MESSAGES_TEXT);

/// What switching nodes means today, on the list.
pub const SWITCHING: Notice = Notice::info(key::SWITCHING_TITLE, key::SWITCHING_TEXT);

/// The help under the field: a refusal that is not a notice says its reason
/// there; otherwise the help depends on what is typed. An empty field asks for
/// a node; a long address (it starts with `/`) says that it names the id.
#[must_use]
pub fn help(typed: &NodeEntry, problem: Option<&NodeRefusal>) -> Key<NoArgs> {
    if let Some(Feedback::Help(reason)) = problem.map(feedback) {
        return reason;
    }
    if typed.text().trim().is_empty() {
        key::BOX_HELP_EMPTY
    } else if typed.is_long_address() {
        key::BOX_HELP_FULL
    } else {
        key::BOX_HELP
    }
}
