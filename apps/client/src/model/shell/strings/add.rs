// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the add flow and of the own contact card, as keys. None has the
//! place of a name.

use super::{CLOSED, TRANSPORT};
use crate::model::first_run::strings::Notice;
use crate::port::chat::{AddFault, CardFault, FindFault, NodesChange, NumberFault, PasteFault};
use crate::text::shell::{add, notice, trust};
use crate::text::{Key, NoArgs};

/// The note under the results of a search: anyone can take a username.
pub const NOT_UNIQUE: Notice = Notice::warn(add::NOT_UNIQUE_TITLE, add::NOT_UNIQUE);

/// What the add of the person of a card shows the owners of its nodes, before
/// the press that connects to them. It names no node: whoever made the card
/// wrote the addresses, and nobody can judge a person by them.
pub const CARD_NODES: Notice = Notice::info(add::CARD_NODES_TITLE, add::CARD_NODES_TEXT);

/// What the owner of the node of a person sees once messages go there: said
/// before the add of an account that a search found, and before the accept of a
/// message request. No card named a node there.
pub const PERSON_NODE: Key<NoArgs> = add::PERSON_NODE;

/// Where the words of a refused search go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindPlaced {
    /// Under the field, as its help in the error state.
    Help(Key<NoArgs>),
    /// In a note under the field.
    Note(Notice),
}

/// The words of a refused search. Not in the design, but the node that does
/// not answer (find sheet, Transport).
#[must_use]
pub const fn find_fault(fault: FindFault) -> FindPlaced {
    match fault {
        FindFault::Format => FindPlaced::Help(add::FIND_FORMAT_HELP),
        FindFault::Suffix => FindPlaced::Help(add::FIND_SUFFIX_HELP),
        FindFault::NotComplete | FindFault::Unclassified => FindPlaced::Note(Notice::warn(
            add::FIND_NOT_COMPLETE_TITLE,
            notice::TRY_AGAIN_TEXT,
        )),
        FindFault::Unreachable => FindPlaced::Note(TRANSPORT),
        FindFault::Refused => FindPlaced::Note(Notice::warn(
            add::FIND_REFUSED_TITLE,
            notice::TRY_LATER_TEXT,
        )),
        FindFault::Closed => FindPlaced::Note(CLOSED),
    }
}

/// The help of the paste field after a pasted text that is not read as a
/// card: the sheet "add a contact", and two texts not in the design. Each is
/// one message, its two sentences together, so a language may order them as
/// it needs.
#[must_use]
pub const fn paste_fault(fault: PasteFault) -> Key<NoArgs> {
    match fault {
        PasteFault::NotACard => add::PASTE_NOT_A_CARD,
        PasteFault::TooLarge => add::PASTE_TOO_LARGE,
        PasteFault::Truncated => add::PASTE_TRUNCATED,
        PasteFault::UnknownVersion => add::PASTE_UNKNOWN_VERSION,
        PasteFault::InvalidCount => add::PASTE_INVALID_COUNT,
        PasteFault::Unusable => add::PASTE_UNUSABLE,
        PasteFault::TrailingBytes => add::PASTE_TRAILING_BYTES,
        PasteFault::Closed => add::PASTE_CLOSED,
    }
}

/// An add refused for changed keys of a person whose message request waits: the
/// number is compared there first.
pub const KEYS_COMPARE: Notice =
    Notice::danger(add::ADD_UNCLASSIFIED_TITLE, add::ADD_KEYS_COMPARE_TEXT);

/// The words of a refused add. The design gives the record mismatch (its
/// second sentence names the contact card, not the link, which is not built),
/// the store and the entry out of date; the rest are not in the design.
#[must_use]
pub const fn add_fault(fault: AddFault) -> Notice {
    match fault {
        AddFault::RecordsDidNotCheck => {
            Notice::danger(add::ADD_RECORDS_TITLE, add::ADD_RECORDS_TEXT)
        }
        AddFault::OwnAccount => Notice::warn(add::ADD_OWN_TITLE, add::ADD_OWN_TEXT),
        AddFault::Gone => Notice::warn(add::ADD_GONE_TITLE, add::ADD_GONE_TEXT),
        // Whoever made the card chose the address, so the words never tell the
        // reader to enter or change one.
        AddFault::AddressNotPublic => {
            Notice::warn(add::ADD_UNCLASSIFIED_TITLE, add::ADD_ADDRESS_TEXT)
        }
        AddFault::Unreachable => TRANSPORT,
        AddFault::Refused => Notice::warn(add::ADD_REFUSED_TITLE, notice::TRY_LATER_TEXT),
        AddFault::DeviceRemoved => Notice::danger(
            add::ADD_DEVICE_REMOVED_TITLE,
            notice::OPEN_DEVICE_REMOVED_TEXT,
        ),
        AddFault::Store => Notice::danger(add::ADD_STORE_TITLE, add::ADD_STORE_TEXT),
        AddFault::NotKnown => Notice::warn(add::ADD_NOT_KNOWN_TITLE, add::ADD_NOT_KNOWN_TEXT),
        AddFault::KeysChanged => Notice::danger(add::ADD_UNCLASSIFIED_TITLE, add::ADD_KEYS_TEXT),
        AddFault::KeysToCompare => {
            Notice::danger(add::ADD_UNCLASSIFIED_TITLE, add::ADD_KEYS_FIRST_TEXT)
        }
        AddFault::RequestUnreadable => {
            Notice::danger(add::ADD_REQUEST_TITLE, add::ADD_REQUEST_TEXT)
        }
        AddFault::HistoryFull => Notice::danger(add::ADD_HISTORY_TITLE, add::ADD_HISTORY_TEXT),
        AddFault::Closed => CLOSED,
        AddFault::Unclassified => Notice::warn(add::ADD_UNCLASSIFIED_TITLE, notice::TRY_AGAIN_TEXT),
    }
}

/// The words of a comparison before an add that was refused, or of a number that
/// could not be computed there. The person is not added and is called no contact.
#[must_use]
pub const fn number_fault(fault: NumberFault) -> Notice {
    match fault {
        NumberFault::Mismatch => Notice::danger(trust::MISMATCH_TITLE, add::COMPARE_MISMATCH_TEXT),
        NumberFault::Retry => Notice::warn(add::COMPARE_CHANGED_TITLE, add::COMPARE_CHANGED_TEXT),
        NumberFault::NotAContact => add_fault(AddFault::KeysChanged),
        NumberFault::NotChanged | NumberFault::Closed | NumberFault::Unclassified => {
            super::trust::number_fault(fault)
        }
    }
}

/// The line of an add that changed the nodes a contact is looked for through, if
/// it did. It never says through which node a message goes: a message can go to
/// another one.
#[must_use]
pub const fn nodes_line(change: NodesChange) -> Option<Key<NoArgs>> {
    match change {
        NodesChange::None => None,
        NodesChange::Card => Some(add::NODES_CHANGED),
        NodesChange::OwnNode => Some(add::NODES_OWN),
    }
}

/// The words of a card that could not be made. Not in the design, but the
/// node that does not answer.
#[must_use]
pub const fn card_fault(fault: CardFault) -> Notice {
    match fault {
        CardFault::NotOpen => Notice::danger(add::CARD_NOT_OPEN_TITLE, notice::OPEN_NOT_OPEN_TEXT),
        CardFault::Unreachable => TRANSPORT,
        CardFault::KeysNotConfirmed => Notice::warn(add::CARD_KEYS_TITLE, notice::TRY_LATER_TEXT),
        CardFault::Refused => Notice::warn(add::CARD_REFUSED_TITLE, notice::TRY_LATER_TEXT),
        CardFault::Closed => CLOSED,
        CardFault::Unclassified => {
            Notice::warn(add::CARD_UNCLASSIFIED_TITLE, notice::TRY_AGAIN_TEXT)
        }
    }
}
