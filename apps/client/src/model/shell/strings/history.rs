// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the ways to free space: the notice of a full history, and the
//! reasons a deletion or a saved retention failed. Each is picked by the
//! variant of a typed state; no text is built in code.

use super::CLOSED;
use crate::model::first_run::strings::Notice;
use crate::model::shell::Full;
use crate::port::space::{ClearFault, KeepFault};
use crate::text::history::{erase, full, keep};

/// The notice of a full history: what was refused, that nothing changed, and
/// what to do. The two buttons under it are drawn by the screen.
#[must_use]
pub const fn full_notice(kind: Full) -> Notice {
    match kind {
        Full::Chat => Notice::warn(full::SEND_CHAT_TITLE, full::SEND_CHAT_TEXT),
        Full::Device => Notice::warn(full::SEND_DEVICE_TITLE, full::SEND_DEVICE_TEXT),
        Full::Accept => Notice::warn(full::ACCEPT_TITLE, full::ACCEPT_TEXT),
    }
}

/// The notice of a received message that was not stored: what is full, and that
/// the message may not be read again. The two buttons under it are the ones of
/// [`full_notice`].
#[must_use]
pub const fn received_notice(kind: Full) -> Notice {
    match kind {
        Full::Chat => Notice::warn(full::SEND_CHAT_TITLE, full::RECEIVED_TEXT),
        Full::Device | Full::Accept => Notice::warn(full::SEND_DEVICE_TITLE, full::RECEIVED_TEXT),
    }
}

/// Why the history of a chat was not deleted: nothing was removed.
#[must_use]
pub const fn clear_fault(fault: ClearFault) -> Notice {
    match fault {
        ClearFault::Damaged => Notice::danger(erase::FAILED_TITLE, erase::DAMAGED_TEXT),
        ClearFault::Closed => CLOSED,
        ClearFault::NotAContact | ClearFault::Store | ClearFault::Unclassified => {
            Notice::danger(erase::FAILED_TITLE, erase::FAILED_TEXT)
        }
    }
}

/// Why the retention was not saved: nothing changed.
#[must_use]
pub const fn keep_fault(fault: KeepFault) -> Notice {
    match fault {
        KeepFault::Closed => CLOSED,
        KeepFault::Store | KeepFault::Unclassified => {
            Notice::danger(keep::FAILED_TITLE, keep::FAILED_TEXT)
        }
    }
}
