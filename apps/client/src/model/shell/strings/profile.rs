// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a profile that was not read or not saved: one notice for each
//! fault. A fault the shell already has words for (the node did not answer,
//! the account is closed, this device was removed) shows those words; every
//! other fault of a save has a notice of its own that says what is true for
//! it, for a change of the name, of the bio or of both.

use super::{CLOSED, TRANSPORT};
use crate::model::first_run::strings::Notice;
use crate::model::shell::ProfileRead;
use crate::port::profile::ProfileFault;
use crate::text::profile::page;
use crate::text::shell::notice;

/// Why the profile was not saved.
#[must_use]
pub const fn save_fault(fault: ProfileFault) -> Notice {
    match fault {
        ProfileFault::Unreachable => TRANSPORT,
        ProfileFault::Closed => CLOSED,
        ProfileFault::DeviceRemoved => device_removed(),
        ProfileFault::Refused => Notice::danger(page::SAVE_REFUSED_TITLE, page::SAVE_REFUSED_TEXT),
        ProfileFault::Store => Notice::danger(page::SAVE_STORE_TITLE, page::SAVE_STORE_TEXT),
        ProfileFault::Busy => Notice::danger(page::SAVE_BUSY_TITLE, page::SAVE_BUSY_TEXT),
        ProfileFault::Stale => Notice::warn(page::SAVE_STALE_TITLE, page::SAVE_STALE_TEXT),
        ProfileFault::NodeRefused => {
            Notice::danger(page::SAVE_NODE_REFUSED_TITLE, page::SAVE_NODE_REFUSED_TEXT)
        }
        ProfileFault::Unclassified => {
            Notice::danger(page::SAVE_UNCLASSIFIED_TITLE, page::SAVE_UNCLASSIFIED_TEXT)
        }
    }
}

/// Why the profile was not read.
#[must_use]
pub const fn read_fault(fault: ProfileFault) -> Notice {
    match fault {
        ProfileFault::Closed => CLOSED,
        ProfileFault::DeviceRemoved => device_removed(),
        ProfileFault::Refused
        | ProfileFault::Stale
        | ProfileFault::Unreachable
        | ProfileFault::NodeRefused
        | ProfileFault::Store
        | ProfileFault::Busy
        | ProfileFault::Unclassified => {
            Notice::danger(page::NOT_READ_TITLE, notice::TRY_AGAIN_TEXT)
        }
    }
}

/// What the Account page says while the node has not confirmed the profile that
/// this device signed last. Only the answer of the node may be lost, so it
/// never says that nothing was published.
#[must_use]
pub const fn not_confirmed(read: &ProfileRead) -> Option<Notice> {
    match read {
        ProfileRead::Loaded(Some(held)) if !held.published => Some(Notice::warn(
            page::NOT_CONFIRMED_TITLE,
            page::NOT_CONFIRMED_TEXT,
        )),
        ProfileRead::Loaded(_)
        | ProfileRead::Idle
        | ProfileRead::Loading(_)
        | ProfileRead::Failed(_) => None,
    }
}

/// The account removed this device.
const fn device_removed() -> Notice {
    Notice::danger(
        notice::OPEN_DEVICE_REMOVED_TITLE,
        notice::OPEN_DEVICE_REMOVED_TEXT,
    )
}
