// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a conversation, as keys: the delivery line, the composer, its
//! refusals, and the notes over the messages.
//!
//! No text here holds a name: a name can read as a sentence of the app, and the
//! head of the chat says who the contact is.

use crate::model::first_run::strings::Notice;
use crate::model::shell::Beside;
use crate::port::chat::{AddedBy, Delivery, EndedWhy, HistoryFault, Rest, SendFault, StoreFault};
use crate::text::history::full;
use crate::text::shell::{chat, notice, trust};
use crate::text::{Key, NoArgs};

/// How loud the line under an own message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loudness {
    /// Nothing to do.
    Quiet,
    /// The message may be missing somewhere, or needs the person.
    Warn,
    /// The message did not go.
    Danger,
}

/// The words under an own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryWords {
    /// The state.
    pub line: Key<NoArgs>,
    /// What more there is to say, on a line of its own.
    pub more: Option<Key<NoArgs>>,
    /// How loud both are.
    pub loudness: Loudness,
}

impl DeliveryWords {
    /// `line` alone, quiet.
    const fn quiet(line: Key<NoArgs>) -> Self {
        Self {
            line,
            more: None,
            loudness: Loudness::Quiet,
        }
    }

    /// `line` of a message that is paused: loud, with why and what to do, under
    /// the newest one only (`newest`).
    const fn paused(line: Key<NoArgs>, newest: bool) -> Self {
        if newest {
            Self {
                line,
                more: Some(chat::SEND_PAUSED_TEXT),
                loudness: Loudness::Warn,
            }
        } else {
            Self::quiet(line)
        }
    }
}

/// The lines below the first one under an own message in `state`, whose words are
/// `words`: `beside` is what the chat says of its place, and `again` whether "Try
/// again" stands under it. A second send of a message that nobody confirmed can
/// arrive twice, which is said only where it can be made, and after why the app
/// gave the message up, when that is known.
#[must_use]
pub const fn lines_below(
    state: Delivery,
    words: DeliveryWords,
    beside: Beside,
    again: bool,
) -> [Option<Key<NoArgs>>; 2] {
    match beside {
        Beside::SameTextBelow => [Some(chat::SAME_TEXT_BELOW), None],
        Beside::UntilAnswer => [Some(chat::WAITING_ANSWER), None],
        Beside::Nothing
            if again && matches!(state, Delivery::NoAnswer | Delivery::Unconfirmed(_)) =>
        {
            [words.more, Some(chat::PARTLY_LOST_MORE)]
        }
        Beside::Nothing => [words.more, None],
    }
}

/// The words of each delivery state. None names a number of devices, a device
/// or what the contact did. A copy that waits says that the app keeps trying
/// only when it does (`app_retries`, see `Shell::app_retries`). A paused one never
/// says that it goes out by itself, nor that it was not sent; `newest_paused` says
/// that it is the newest one of the chat. An unconfirmed message has the line of
/// one without an answer and is louder: it may be lost.
#[must_use]
pub const fn delivery_words(
    state: Delivery,
    app_retries: bool,
    newest_paused: bool,
) -> DeliveryWords {
    match state {
        Delivery::Paused => DeliveryWords::paused(chat::PAUSED, newest_paused),
        Delivery::Partly(Rest::Paused) => DeliveryWords::paused(chat::PARTLY_PAUSED, newest_paused),
        Delivery::Waiting if app_retries => DeliveryWords::quiet(chat::WAITING),
        Delivery::Waiting => DeliveryWords::quiet(chat::WAITING_SHORT),
        Delivery::Sent => DeliveryWords::quiet(chat::SENT),
        Delivery::Partly(Rest::Waiting) if app_retries => {
            DeliveryWords::quiet(chat::PARTLY_WAITING)
        }
        Delivery::Partly(Rest::Waiting) => DeliveryWords::quiet(chat::PARTLY_WAITING_SHORT),
        Delivery::Partly(Rest::NoAnswer) => DeliveryWords::quiet(chat::PARTLY_NO_ANSWER),
        Delivery::Partly(Rest::Lost) => DeliveryWords {
            line: chat::PARTLY_LOST,
            more: Some(chat::PARTLY_LOST_MORE),
            loudness: Loudness::Warn,
        },
        Delivery::NoAnswer => DeliveryWords::quiet(chat::NO_ANSWER),
        Delivery::NotKnown => DeliveryWords::quiet(chat::NOT_KNOWN),
        Delivery::Unconfirmed(why) => DeliveryWords {
            line: chat::NO_ANSWER,
            more: match why {
                Some(why) => Some(ended_why(why)),
                None => None,
            },
            loudness: Loudness::Warn,
        },
        Delivery::NotDelivered => DeliveryWords {
            line: chat::NOT_DELIVERED,
            more: None,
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
        Delivery::Paused => (chat::PAUSED_SHORT, Loudness::Warn),
        Delivery::Partly(Rest::Paused) => (chat::PARTLY_PAUSED_SHORT, Loudness::Warn),
        Delivery::Sent => (chat::SENT, Loudness::Quiet),
        Delivery::Partly(Rest::Waiting) => (chat::PARTLY_WAITING_SHORT, Loudness::Quiet),
        Delivery::Partly(Rest::NoAnswer) => (chat::PARTLY_NO_ANSWER_SHORT, Loudness::Quiet),
        Delivery::Partly(Rest::Lost) => (chat::PARTLY_LOST_SHORT, Loudness::Warn),
        Delivery::NoAnswer => (chat::NO_ANSWER_SHORT, Loudness::Quiet),
        Delivery::NotKnown => (chat::NOT_KNOWN_SHORT, Loudness::Quiet),
        Delivery::Unconfirmed(_) => (chat::NO_ANSWER_SHORT, Loudness::Warn),
        Delivery::NotDelivered => (chat::NOT_DELIVERED_SHORT, Loudness::Danger),
    }
}

/// Why the app gave a message up.
const fn ended_why(why: EndedWhy) -> Key<NoArgs> {
    match why {
        EndedWhy::Expired => chat::WHY_EXPIRED,
        EndedWhy::ContactGone => chat::WHY_CONTACT_GONE,
        EndedWhy::AccountSealed => chat::WHY_ACCOUNT_SEALED,
        EndedWhy::HistoryGone => chat::WHY_HISTORY_GONE,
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

/// Who can read a chat with a contact that was added as `added_by`. It says the
/// same of a card and of a username: anyone can take a name, so the line never
/// says that the contact is the person of that name. A contact from a request
/// and one of an unknown origin have no line.
#[must_use]
pub const fn readers_of(added_by: AddedBy) -> Option<Key<NoArgs>> {
    match added_by {
        AddedBy::Card | AddedBy::Username => Some(chat::PRIVATE),
        AddedBy::Request | AddedBy::NotKnown => None,
    }
}

/// The note over the composer of a contact added by card or by username, until
/// a message of the contact is stored: the messages arrive as a request.
pub const HELD_NOTE: Notice = Notice::info(chat::HELD_NOTE_TITLE, chat::HELD_NOTE_TEXT);

/// A message of an earlier run that was not sent. Nobody has it, and it goes out
/// or away by a press only.
pub const UNSENT: Notice = Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::UNSENT_TEXT);

/// Why a text was not stored at the press of Send. It is still in the box and
/// nothing was sent.
#[must_use]
pub const fn store_fault(fault: StoreFault) -> Notice {
    match fault {
        StoreFault::Full => Notice::warn(chat::SEND_OUTBOX_FULL_TITLE, chat::UNSENT_FULL_TEXT),
        StoreFault::NotWritten => {
            Notice::danger(chat::SEND_NOT_SAVED_TITLE, chat::NOTHING_WAS_SENT)
        }
        // The model says nothing of it: the chat is read again.
        StoreFault::NotThere => send_fault(SendFault::NotThere),
        StoreFault::Refused(fault) => send_fault(fault),
    }
}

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
        // The model says nothing of it: the chat is read again.
        SendFault::NotThere => Notice::warn(chat::SEND_NOT_KNOWN_TITLE, chat::SEND_NOT_SAVED_TEXT),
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
        SendFault::KeysChanged => {
            Notice::danger(chat::SEND_KEYS_CHANGED_TITLE, chat::SEND_KEYS_CHANGED_TEXT)
        }
        SendFault::NoInbox => Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::SEND_NO_INBOX_TEXT),
        SendFault::NotAccepted => {
            Notice::warn(chat::SEND_NOT_ACCEPTED_TITLE, chat::SEND_NOT_ACCEPTED_TEXT)
        }
        SendFault::NotAContact => {
            Notice::warn(trust::NOT_A_CONTACT_TITLE, chat::SEND_NOT_A_CONTACT_TEXT)
        }
        SendFault::NoDevice => Notice::warn(chat::SEND_NOT_SENT_TITLE, chat::SEND_NO_DEVICE_TEXT),
        // The text is in the profile still, so it says "not sent", not "not saved".
        SendFault::StoreFailed => {
            Notice::danger(chat::SEND_NOT_SENT_TITLE, chat::SEND_STORE_FAILED_TEXT)
        }
        SendFault::TooLong => Notice::warn(chat::SEND_TOO_LONG_TITLE, chat::SEND_TOO_LONG_TEXT),
        SendFault::Empty => Notice::warn(chat::SEND_EMPTY_TITLE, chat::SEND_EMPTY_TEXT),
        SendFault::Busy => Notice::warn(chat::SEND_BUSY_TITLE, chat::SEND_BUSY_TEXT),
        SendFault::Closed => Notice::warn(chat::SEND_NOT_KNOWN_TITLE, chat::SEND_NOT_KNOWN_TEXT),
        SendFault::Unclassified => Notice::warn(chat::SEND_NOT_SENT_TITLE, notice::TRY_AGAIN_TEXT),
    }
}
