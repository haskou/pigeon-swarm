// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the alias of a contact: why an alias was not saved. Each is
//! picked by the variant of a typed fault; no text is built in code.

use super::CLOSED;
use crate::model::first_run::strings::Notice;
use crate::port::chat::AliasFault;
use crate::text::shell::alias;
use crate::text::{Key, NoArgs};

/// Where the words of a refused save go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasPlaced {
    /// Under the field, as its help in the error state: the text itself is
    /// what is wrong.
    Help(Key<NoArgs>),
    /// In a note under the field: the alias is fine and could not be saved.
    Note(Notice),
}

/// The words of a refused removal of the alias: it is as it was. A removal
/// takes no text, so the faults about the text cannot come and say the generic
/// words.
#[must_use]
pub const fn remove_fault(fault: AliasFault) -> Notice {
    match fault {
        AliasFault::Closed => CLOSED,
        AliasFault::NotAContact => {
            Notice::danger(alias::REMOVE_FAILED_TITLE, alias::NOT_A_CONTACT_TEXT)
        }
        AliasFault::Empty
        | AliasFault::TooLong
        | AliasFault::ControlCharacter
        | AliasFault::Store
        | AliasFault::Unclassified => {
            Notice::danger(alias::REMOVE_FAILED_TITLE, alias::FAILED_TEXT)
        }
    }
}

/// The words of a refused save: the alias is as it was.
#[must_use]
pub const fn alias_fault(fault: AliasFault) -> AliasPlaced {
    match fault {
        AliasFault::Empty => AliasPlaced::Help(alias::EMPTY_HELP),
        AliasFault::TooLong => AliasPlaced::Help(alias::TOO_LONG_HELP),
        AliasFault::ControlCharacter => AliasPlaced::Help(alias::CONTROL_HELP),
        AliasFault::NotAContact => AliasPlaced::Note(Notice::danger(
            alias::FAILED_TITLE,
            alias::NOT_A_CONTACT_TEXT,
        )),
        AliasFault::Store | AliasFault::Unclassified => {
            AliasPlaced::Note(Notice::danger(alias::FAILED_TITLE, alias::FAILED_TEXT))
        }
        AliasFault::Closed => AliasPlaced::Note(CLOSED),
    }
}
