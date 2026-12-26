// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the message requests, as keys: the chip of a row, what the
//! page says after an accept or a deletion, and why one was refused. Each is
//! picked by the variant of a typed state; no text is built in code.
//!
//! No text here says that a sender is verified before the accept: a number
//! that matched is "compared".

use super::CLOSED;
use crate::model::first_run::strings::Notice;
use crate::port::chat::{
    AcceptFault, Accepted, ListFault, NumberFault, RequestDeleteFault, RequestTrust,
};
use crate::text::arguments::Counted;
use crate::text::history::full;
use crate::text::requests::{accept, compare, delete, list, request};
use crate::text::shell::{chat, trust};
use crate::text::{Key, NoArgs};

/// The chip of a request in the list and in its panel.
#[must_use]
pub const fn chip(trust: RequestTrust) -> Key<NoArgs> {
    match trust {
        RequestTrust::Compared => request::COMPARED,
        RequestTrust::NotCompared | RequestTrust::KeysChanged => request::NOT_CONFIRMED,
    }
}

/// The value of a message that counts requests: a number, never a name.
#[must_use]
pub fn counted(count: usize) -> Counted {
    Counted {
        count: u64::try_from(count).unwrap_or(u64::MAX),
    }
}

/// The first line of the list: it says that the senders are not confirmed
/// while no number of the list was compared.
#[must_use]
pub const fn intro(any_compared: bool) -> Key<NoArgs> {
    if any_compared {
        list::INTRO_COMPARED
    } else {
        list::INTRO
    }
}

/// The first line after an accept: it says that the messages are in the chat
/// only when at least one is there and none is missing that was never kept.
#[must_use]
pub const fn accepted(done: &Accepted) -> Key<NoArgs> {
    if done.texts_in_chat() {
        accept::ACCEPTED
    } else {
        accept::ACCEPTED_NO_TEXT
    }
}

/// The note under the messages of a request, `many` of them or one. After a
/// comparison that matched the sender is no unconfirmed one any more, and the
/// note says what is still not checked.
#[must_use]
pub const fn texts_note(trust: RequestTrust, many: bool) -> Key<NoArgs> {
    match trust {
        RequestTrust::Compared => request::MESSAGE_NOT_CHECKED,
        RequestTrust::NotCompared | RequestTrust::KeysChanged if many => {
            request::MESSAGES_NOTE_MANY
        }
        RequestTrust::NotCompared | RequestTrust::KeysChanged => request::MESSAGE_NOTE,
    }
}

/// What the dialog of the accept says: it does not call a sender whose number
/// was compared unconfirmed.
#[must_use]
pub const fn accept_body(trust: RequestTrust) -> Key<NoArgs> {
    match trust {
        RequestTrust::Compared => request::ACCEPT_HINT,
        RequestTrust::NotCompared | RequestTrust::KeysChanged => accept::BODY,
    }
}

/// The keys of the sender are marked as changed.
pub const KEYS_CHANGED: Notice = Notice::danger(request::KEYS_TITLE, request::KEYS_TEXT);

/// The request on the page is not in the list any more. It does not say why:
/// the client does not know.
pub const GONE: Notice = Notice::info(request::GONE_TITLE, request::GONE_TEXT);

/// Why the list was not read.
#[must_use]
pub const fn list_fault(fault: ListFault) -> Notice {
    match fault {
        ListFault::Closed => CLOSED,
        ListFault::Changed | ListFault::Store | ListFault::Unclassified => {
            Notice::danger(list::FAILED_TITLE, list::FAILED_TEXT)
        }
    }
}

/// Why a request was not accepted. After [`AcceptFault::Closed`] nothing is
/// known, so its words do not say whether it was accepted.
#[must_use]
pub const fn accept_fault(fault: AcceptFault) -> Notice {
    match fault {
        AcceptFault::Closed => CLOSED,
        AcceptFault::HistoryFull => Notice::danger(full::ACCEPT_TITLE, full::ACCEPT_TEXT),
        AcceptFault::Unreachable => Notice::warn(accept::FAILED_TITLE, chat::SEND_UNREACHABLE_TEXT),
        AcceptFault::Refused => Notice::danger(accept::FAILED_TITLE, accept::FAILED_REFUSED),
        AcceptFault::RecordsDidNotCheck => {
            Notice::danger(accept::FAILED_TITLE, accept::FAILED_RECORDS)
        }
        AcceptFault::DeviceRemoved => Notice::danger(
            chat::SEND_DEVICE_REMOVED_TITLE,
            chat::SEND_DEVICE_REMOVED_TEXT,
        ),
        AcceptFault::KeysChanged => Notice::danger(accept::FAILED_TITLE, accept::FAILED_KEYS),
        AcceptFault::Unreadable => Notice::danger(accept::FAILED_TITLE, delete::FAILED_UNREADABLE),
        AcceptFault::Gone => GONE,
        AcceptFault::Busy => Notice::warn(accept::FAILED_TITLE, chat::SEND_BUSY_TEXT),
        AcceptFault::Unclassified => Notice::danger(accept::FAILED_TITLE, accept::FAILED_OTHER),
    }
}

/// Why a request, or all of them, was not deleted: nothing was removed.
#[must_use]
pub const fn delete_fault(fault: RequestDeleteFault) -> Notice {
    match fault {
        RequestDeleteFault::Closed => CLOSED,
        RequestDeleteFault::NotARequest | RequestDeleteFault::Accepted => GONE,
        RequestDeleteFault::Unreadable => {
            Notice::danger(delete::FAILED_TITLE, delete::FAILED_UNREADABLE)
        }
        RequestDeleteFault::HistoryUnreadable => {
            Notice::danger(delete::FAILED_TITLE, delete::FAILED_HISTORY)
        }
        RequestDeleteFault::Store | RequestDeleteFault::Unclassified => {
            Notice::danger(delete::FAILED_TITLE, delete::FAILED_OTHER)
        }
    }
}

/// Why the number of a request was not shown, or not compared. None names
/// the sender.
#[must_use]
pub const fn number_fault(fault: NumberFault) -> Notice {
    match fault {
        NumberFault::Mismatch => Notice::danger(compare::MISMATCH_TITLE, compare::MISMATCH_TEXT),
        NumberFault::NotAContact => GONE,
        NumberFault::Retry => Notice::warn(compare::CHANGED_TITLE, compare::CHANGED_TEXT),
        NumberFault::NotChanged => Notice::info(trust::NOT_CHANGED_TITLE, compare::NOTHING_TEXT),
        NumberFault::Closed => CLOSED,
        NumberFault::Unclassified => Notice::warn(
            trust::NUMBER_UNCLASSIFIED_TITLE,
            crate::text::shell::notice::TRY_AGAIN_TEXT,
        ),
    }
}
