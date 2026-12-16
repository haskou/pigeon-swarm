// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a conversation, as keys: the delivery line, the composer, its
//! refusals, and the notes over the messages.
//!
//! A name goes into a sentence only at the place of a [`Line::Named`]
//! message, never by formatting a string.

use super::{CLOSED, Line, PersonNotice};
use crate::model::first_run::strings::{NotBuilt, Notice, Tone};
use crate::port::chat::{HistoryFault, NotDeliveredWhy, SendFault};
use crate::text::history::full;
use crate::text::shell::{chat, not_built, notice};

/// Confirming a contact held by username.
pub const HELD_CONFIRM: NotBuilt = NotBuilt {
    what: not_built::HELD_CONFIRM,
};
/// The profile of a contact held by username.
pub const HELD_PROFILE: NotBuilt = NotBuilt {
    what: not_built::HELD_PROFILE,
};

/// "Delivered": a receipt from the contact, which nothing sends yet.
pub const DELIVERED: NotBuilt = NotBuilt {
    what: not_built::DELIVERED,
};

/// The second line of a message that will not go out: why, where the
/// reason says more than the first line. Not in the design.
#[must_use]
pub const fn not_delivered_why(why: NotDeliveredWhy) -> Option<Line> {
    match why {
        NotDeliveredWhy::Unreachable => None,
        NotDeliveredWhy::Expired => Some(Line::Plain(chat::WHY_EXPIRED)),
        NotDeliveredWhy::Revoked => Some(Line::Named(chat::WHY_REVOKED)),
        NotDeliveredWhy::DeviceNotActive => Some(Line::Plain(chat::WHY_DEVICE_NOT_ACTIVE)),
        NotDeliveredWhy::ContactGone => Some(Line::Named(chat::WHY_CONTACT_GONE)),
        NotDeliveredWhy::AccountSealed => Some(Line::Named(chat::WHY_ACCOUNT_SEALED)),
        NotDeliveredWhy::Unacknowledged => Some(Line::Named(chat::WHY_UNACKNOWLEDGED)),
        NotDeliveredWhy::HistoryGone => Some(Line::Plain(chat::WHY_HISTORY_GONE)),
    }
}

/// The note of a conversation whose history cannot be read. Not in the
/// design, but adapted from its unreadable contact.
pub const DAMAGED: Notice = Notice::danger(chat::DAMAGED_TITLE, chat::DAMAGED_TEXT);

/// Why a page of the history was not read. Not in the design.
#[must_use]
pub const fn history_fault(fault: HistoryFault) -> Notice {
    match fault {
        HistoryFault::Damaged => DAMAGED,
        HistoryFault::Store | HistoryFault::Unclassified => Notice::warn(
            chat::HISTORY_UNREADABLE_TITLE,
            chat::HISTORY_UNREADABLE_TEXT,
        ),
        HistoryFault::Closed => Notice::danger(notice::CLOSED_TITLE, notice::START_AGAIN_TEXT),
    }
}

/// The note over the composer of a contact held by username, until the
/// contact has written: the messages go as a request.
pub const HELD_NOTE: PersonNotice = PersonNotice::new(
    Tone::Info,
    Line::Named(chat::HELD_NOTE_TITLE),
    Line::Named(chat::HELD_NOTE_TEXT),
);

/// Why a send was refused: each refusal with its own words. Not in the
/// design, which draws no send refusal.
#[must_use]
pub const fn send_fault(fault: SendFault) -> Notice {
    match fault {
        SendFault::NotSent => Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::SEND_NOT_SENT_TEXT),
        // The row of a text that could not go back into the box: the notice
        // over the composer has the buttons.
        SendFault::ConversationFull => Notice::warn(full::SEND_CHAT_TITLE, chat::NOTHING_WAS_SENT),
        SendFault::HistoryFull => Notice::warn(full::SEND_DEVICE_TITLE, chat::NOTHING_WAS_SENT),
        SendFault::NotSaved => {
            Notice::danger(chat::SEND_NOT_SAVED_TITLE, chat::SEND_NOT_SAVED_TEXT)
        }
        SendFault::Unreachable => {
            Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::SEND_UNREACHABLE_TEXT)
        }
        SendFault::Refused => Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::SEND_REFUSED_TEXT),
        SendFault::OutboxFull => {
            Notice::warn(chat::SEND_OUTBOX_FULL_TITLE, chat::SEND_OUTBOX_FULL_TEXT)
        }
        SendFault::RecordsDidNotCheck => {
            Notice::danger(chat::SEND_RECORDS_TITLE, chat::NOTHING_WAS_SENT)
        }
        SendFault::OwnAccount => Notice::danger(chat::SEND_OWN_TITLE, chat::NOTHING_WAS_SENT),
        SendFault::DeviceRemoved => Notice::danger(
            chat::SEND_DEVICE_REMOVED_TITLE,
            chat::SEND_DEVICE_REMOVED_TEXT,
        ),
        SendFault::Paused => Notice::danger(chat::SEND_PAUSED_TITLE, chat::SEND_PAUSED_TEXT),
        SendFault::TooLong => Notice::warn(chat::SEND_TOO_LONG_TITLE, chat::SEND_TOO_LONG_TEXT),
        SendFault::Empty => Notice::warn(chat::SEND_EMPTY_TITLE, chat::SEND_EMPTY_TEXT),
        SendFault::Busy => Notice::warn(chat::SEND_BUSY_TITLE, chat::SEND_BUSY_TEXT),
        SendFault::Closed => CLOSED,
        SendFault::Unclassified => Notice::warn(chat::SEND_NOT_SENT_TITLE, notice::TRY_AGAIN_TEXT),
    }
}
