// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a conversation, as keys: the delivery line, the composer, its
//! refusals, and the notes over the messages.
//!
//! A name goes into a sentence only at the place of a [`Line::Named`]
//! message, never by formatting a string.

use super::{Line, PersonNotice};
use crate::model::first_run::strings::{NotBuilt, Notice, Tone};
use crate::port::chat::{Delivery, HistoryFault, NotDeliveredWhy, Rest, SendFault};
use crate::text::history::full;
use crate::text::shell::{chat, not_built, notice};
use crate::text::{Key, NoArgs};

/// Confirming a contact held by username.
pub const HELD_CONFIRM: NotBuilt = NotBuilt {
    what: not_built::HELD_CONFIRM,
};
/// The profile of a contact held by username.
pub const HELD_PROFILE: NotBuilt = NotBuilt {
    what: not_built::HELD_PROFILE,
};

/// "Delivered": the device of the contact confirmed the message, which the app
/// does not show yet.
pub const DELIVERED: NotBuilt = NotBuilt {
    what: not_built::DELIVERED,
};

/// How loud the line under an own message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loudness {
    /// Nothing to do.
    Quiet,
    /// The message may be missing somewhere.
    Warn,
    /// The message did not go.
    Danger,
}

/// The words under an own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryWords {
    /// The state.
    pub line: Line,
    /// What more there is to say, on a second line.
    pub more: Option<Line>,
    /// How loud both are.
    pub loudness: Loudness,
}

impl DeliveryWords {
    /// `line` alone, quiet.
    const fn quiet(line: Line) -> Self {
        Self {
            line,
            more: None,
            loudness: Loudness::Quiet,
        }
    }
}

/// The words of each delivery state. None names a number of devices, a device
/// or what the contact did. A copy that waits says that the app keeps trying
/// only when it does (`app_retries`, see `Shell::app_retries`).
#[must_use]
pub const fn delivery_words(state: Delivery, app_retries: bool) -> DeliveryWords {
    match state {
        Delivery::Waiting if app_retries => DeliveryWords::quiet(Line::Plain(chat::WAITING)),
        Delivery::Waiting => DeliveryWords::quiet(Line::Plain(chat::WAITING_SHORT)),
        Delivery::Sent => DeliveryWords::quiet(Line::Plain(chat::SENT)),
        Delivery::Partly(Rest::Waiting) if app_retries => {
            DeliveryWords::quiet(Line::Named(chat::PARTLY_WAITING))
        }
        Delivery::Partly(Rest::Waiting) => {
            DeliveryWords::quiet(Line::Plain(chat::PARTLY_WAITING_SHORT))
        }
        Delivery::Partly(Rest::NoAnswer) => {
            DeliveryWords::quiet(Line::Named(chat::PARTLY_NO_ANSWER))
        }
        Delivery::Partly(Rest::Lost) => DeliveryWords {
            line: Line::Named(chat::PARTLY_LOST),
            more: Some(Line::Named(chat::PARTLY_LOST_MORE)),
            loudness: Loudness::Warn,
        },
        Delivery::NoAnswer => DeliveryWords::quiet(Line::Named(chat::NO_ANSWER)),
        Delivery::NotKnown => DeliveryWords::quiet(Line::Plain(chat::NOT_KNOWN)),
        Delivery::NotDelivered(why) => DeliveryWords {
            line: Line::Named(chat::NOT_DELIVERED),
            more: match why {
                Some(why) => Some(not_delivered_why(why)),
                None => None,
            },
            loudness: Loudness::Danger,
        },
    }
}

/// The short form of a delivery state, for the row of a chat: the same state,
/// the same loudness, with no name and no promise that the app keeps trying.
#[must_use]
pub const fn short_words(state: Delivery) -> (Key<NoArgs>, Loudness) {
    match state {
        Delivery::Waiting => (chat::WAITING_SHORT, Loudness::Quiet),
        Delivery::Sent => (chat::SENT, Loudness::Quiet),
        Delivery::Partly(Rest::Waiting) => (chat::PARTLY_WAITING_SHORT, Loudness::Quiet),
        Delivery::Partly(Rest::NoAnswer) => (chat::PARTLY_NO_ANSWER_SHORT, Loudness::Quiet),
        Delivery::Partly(Rest::Lost) => (chat::PARTLY_LOST_SHORT, Loudness::Warn),
        Delivery::NoAnswer => (chat::NO_ANSWER_SHORT, Loudness::Quiet),
        Delivery::NotKnown => (chat::NOT_KNOWN_SHORT, Loudness::Quiet),
        Delivery::NotDelivered(_) => (chat::NOT_DELIVERED_SHORT, Loudness::Danger),
    }
}

/// Why a message will not go out.
const fn not_delivered_why(why: NotDeliveredWhy) -> Line {
    match why {
        NotDeliveredWhy::Expired => Line::Plain(chat::WHY_EXPIRED),
        NotDeliveredWhy::ContactGone => Line::Named(chat::WHY_CONTACT_GONE),
        NotDeliveredWhy::AccountSealed => Line::Named(chat::WHY_ACCOUNT_SEALED),
        NotDeliveredWhy::Unacknowledged => Line::Named(chat::WHY_UNACKNOWLEDGED),
        NotDeliveredWhy::HistoryGone => Line::Plain(chat::WHY_HISTORY_GONE),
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

/// Why a send did not go: each refusal with its own words, and the send whose
/// answer never came. Not in the design, which draws no send refusal.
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
        SendFault::TooManyUnconfirmed => {
            Notice::warn(chat::SEND_UNCONFIRMED_TITLE, chat::NOTHING_WAS_SENT)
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
        SendFault::Closed => Notice::warn(chat::SEND_NOT_KNOWN_TITLE, chat::SEND_NOT_KNOWN_TEXT),
        SendFault::Unclassified => Notice::warn(chat::SEND_NOT_SENT_TITLE, notice::TRY_AGAIN_TEXT),
    }
}
