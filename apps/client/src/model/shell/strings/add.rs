// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the add flow and of the own contact card, as keys.
//!
//! A name typed or found is untrusted: the screen draws it isolated, at the
//! place the message gives it.

use super::{CLOSED, TRANSPORT};
use crate::model::first_run::strings::Notice;
use crate::port::chat::{AddFault, CardFault, FindFault, PasteFault};
use crate::text::shell::{add, notice};
use crate::text::{Key, NoArgs};

/// The first 16 digits of an account id in hex, in 4 groups, as the design
/// writes a fingerprint.
#[must_use]
pub fn fingerprint(hex: &str) -> String {
    let digits: Vec<char> = hex
        .chars()
        .take(16)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    digits
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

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
        AddFault::RequestUnreadable => {
            Notice::danger(add::ADD_REQUEST_TITLE, add::ADD_REQUEST_TEXT)
        }
        AddFault::HistoryFull => Notice::danger(add::ADD_HISTORY_TITLE, add::ADD_HISTORY_TEXT),
        AddFault::Closed => CLOSED,
        AddFault::Unclassified => Notice::warn(add::ADD_UNCLASSIFIED_TITLE, notice::TRY_AGAIN_TEXT),
    }
}

/// The words of a card that could not be made. Not in the design, but the
/// node that does not answer.
#[must_use]
pub const fn card_fault(fault: CardFault) -> Notice {
    match fault {
        CardFault::NotOpen => Notice::danger(add::CARD_NOT_OPEN_TITLE, notice::OPEN_NOT_OPEN_TEXT),
        CardFault::Unreachable => TRANSPORT,
        CardFault::Refused => Notice::warn(add::CARD_REFUSED_TITLE, notice::TRY_LATER_TEXT),
        CardFault::Closed => CLOSED,
        CardFault::Unclassified => {
            Notice::warn(add::CARD_UNCLASSIFIED_TITLE, notice::TRY_AGAIN_TEXT)
        }
    }
}
