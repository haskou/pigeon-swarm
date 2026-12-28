// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the name of an own device: why it was not saved or not removed.
//! Each is picked by the variant of a typed fault; no text is built in code.

use super::CLOSED;
use super::alias::NamePlaced;
use crate::model::first_run::strings::Notice;
use crate::port::chat::NameFault;
use crate::port::devices::DeviceNameFault;
use crate::text::shell::device_name as key;

/// The words of a refused save: the name is as it was.
#[must_use]
pub const fn save_fault(fault: DeviceNameFault) -> NamePlaced {
    let text = match fault {
        DeviceNameFault::Text(NameFault::Empty) => return NamePlaced::Help(key::EMPTY_HELP),
        DeviceNameFault::Text(NameFault::TooLong) => return NamePlaced::Help(key::TOO_LONG_HELP),
        DeviceNameFault::Text(NameFault::ControlCharacter) => {
            return NamePlaced::Help(key::CONTROL_HELP);
        }
        DeviceNameFault::Closed => return NamePlaced::Note(CLOSED),
        DeviceNameFault::NotListed => key::NOT_LISTED_TEXT,
        DeviceNameFault::Text(NameFault::Unclassified)
        | DeviceNameFault::Store
        | DeviceNameFault::Unclassified => key::FAILED_TEXT,
    };
    NamePlaced::Note(Notice::danger(key::FAILED_TITLE, text))
}

/// The words of a refused removal: the name is as it was. A removal takes no
/// text, so the faults about the text cannot come and say the generic words.
#[must_use]
pub const fn remove_fault(fault: DeviceNameFault) -> Notice {
    let text = match fault {
        DeviceNameFault::Closed => return CLOSED,
        DeviceNameFault::NotListed => key::NOT_LISTED_TEXT,
        DeviceNameFault::Text(_) | DeviceNameFault::Store | DeviceNameFault::Unclassified => {
            key::FAILED_TEXT
        }
    };
    Notice::danger(key::REMOVE_FAILED_TITLE, text)
}
