// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a conversation: the delivery line, the composer, its
//! refusals, and the notes over the messages.
//!
//! Taken from the approved design ("Chat / conversation, text only", "Chat /
//! keys changed") where it draws them; the rest are marked "not in the
//! design" and wait for a copy review. A name goes into a sentence only as a
//! [`Framed`] slot, never by formatting a string.

use crate::model::first_run::strings::Tone;
use crate::model::shell::bridge::{NotBuilt, Notice};
use crate::port::chat::{HistoryFault, NotDeliveredWhy, SendFault};

use super::{Framed, NamedNotice};

/// The name of the button in the head of a conversation that opens the
/// details of the contact.
pub const CHAT_DETAILS: &str = "Chat details";
/// The control over the messages that reads the page before them. Not in the
/// design: the design loads on scroll, which the client does not listen for.
pub const SHOW_OLDER: &str = "Show older messages";
/// While an older page is read.
pub const LOADING_OLDER: &str = "Loading older messages…";
/// The line of an empty conversation.
pub const PRIVATE: Framed = Framed::named("Only you and ", " can read what happens here.");
/// The name of the button of the composer.
pub const SEND: &str = "Send";
/// The words around the name in the placeholder of the composer.
pub const PLACEHOLDER: Framed = Framed::named("Message ", "");
/// The placeholder of a composer that takes nothing. Not in the design.
pub const COMPOSER_OFF: &str = "Sending is off for this chat";
/// "Compare number" in the bar of a paused conversation.
pub const COMPARE_NUMBER: &str = "Compare number";
/// Under a message this device could not store. Not in the design.
pub const NOT_SAVED: &str = "Not saved on this device";
/// The delivery line of a message no node took yet.
pub const WAITING: &str = "Waiting to send. It goes out as soon as a node is reachable.";
/// The delivery line of a message a node took.
pub const SENT: &str = "Sent";
/// The delivery line of an own message whose send runs.
pub const SENDING: &str = "Sending…";
/// The delivery line of a message that will not go out.
pub const NOT_DELIVERED: Framed = Framed::named("Not delivered. ", " may not have it.");
/// The button beside it.
pub const TRY_AGAIN: &str = "Try again";

/// The second line of a message that will not go out: why, where the
/// reason says more than the first line. Not in the design.
#[must_use]
pub const fn not_delivered_why(why: NotDeliveredWhy) -> Option<Framed> {
    match why {
        NotDeliveredWhy::Unreachable => None,
        NotDeliveredWhy::Expired => Some(Framed::plain("It waited too long.")),
        NotDeliveredWhy::Revoked => Some(Framed::named("", " removed that device.")),
        NotDeliveredWhy::DeviceNotActive => Some(Framed::plain("That device is no longer active.")),
        NotDeliveredWhy::ContactGone => Some(Framed::named("", " is no longer your contact.")),
        NotDeliveredWhy::AccountSealed => Some(Framed::named("", "’s account is closed.")),
        NotDeliveredWhy::Unacknowledged => {
            Some(Framed::named("", " did not confirm that it arrived."))
        }
        NotDeliveredWhy::HistoryGone => {
            Some(Framed::plain("The message is no longer on this device."))
        }
    }
}

/// The note of a conversation whose history cannot be read. Not in the
/// design, but adapted from its unreadable contact.
pub const DAMAGED: Notice = Notice {
    tone: Tone::Danger,
    title: "This conversation cannot be read on this device",
    text: "Sending is off for this chat.",
};

/// Why a page of the history was not read. Not in the design.
#[must_use]
pub const fn history_fault(fault: HistoryFault) -> Notice {
    match fault {
        HistoryFault::Damaged => DAMAGED,
        HistoryFault::Store | HistoryFault::Unclassified => Notice {
            tone: Tone::Warn,
            title: "The messages could not be read",
            text: "Open the chat again to try once more.",
        },
        HistoryFault::Closed => Notice {
            tone: Tone::Danger,
            title: "Your account is closed",
            text: "Start Pigeon Swarm again.",
        },
    }
}

/// The note over the composer of a contact held by username, until the
/// contact has written: the messages go as a request.
pub const HELD_NOTE: NamedNotice = NamedNotice {
    tone: Tone::Info,
    title: Framed::named("", " has not written back yet"),
    text: Framed::named(
        "Your messages go to ",
        " as a request. They can accept or ignore it. You are not told if they ignore it.",
    ),
};
/// The line of the start card of a contact held by username: the person was
/// not verified, so it does not say that only the two of them can read.
pub const HELD_PRIVATE: &str =
    "Only you and the owner of this username can read what happens here.";
/// The line under the start card of a contact held by username that has not
/// written.
pub const HELD_EMPTY: Framed =
    Framed::named("Say hello. ", " gets your first message as a request.");
/// Confirming a contact held by username.
pub const HELD_CONFIRM: NotBuilt = NotBuilt {
    what: "Confirming a contact added by username",
};
/// The profile of a contact held by username.
pub const HELD_PROFILE: NotBuilt = NotBuilt {
    what: "The profile of a contact added by username",
};

/// "Delivered": a receipt from the contact, which nothing sends yet.
pub const DELIVERED: NotBuilt = NotBuilt {
    what: "Delivered: a receipt from the contact",
};

/// Why a send was refused: each refusal with its own words. Not in the
/// design, which draws no send refusal.
#[must_use]
pub const fn send_fault(fault: SendFault) -> NamedNotice {
    let (tone, title, text) = match fault {
        SendFault::NotSent => (
            Tone::Warn,
            "Not sent.",
            "No node took your message. Try again.",
        ),
        SendFault::ConversationFull => (
            Tone::Warn,
            "This conversation is full on this device.",
            "Delete this conversation to make room.",
        ),
        SendFault::HistoryFull => (
            Tone::Warn,
            "The message history of this device is full.",
            "Delete a conversation to send more.",
        ),
        SendFault::NotSaved => (
            Tone::Danger,
            "The message could not be saved on this device.",
            "Check the conversation before you send it again.",
        ),
        SendFault::Unreachable => (
            Tone::Warn,
            "Not sent.",
            "Your node cannot be reached. Try again.",
        ),
        SendFault::Refused => (
            Tone::Warn,
            "Not sent.",
            "Your node refused the message. Try again later.",
        ),
        SendFault::OutboxFull => (
            Tone::Warn,
            "Too many messages are waiting to send.",
            "Wait until some are sent, then try again.",
        ),
        SendFault::RecordsDidNotCheck => (
            Tone::Danger,
            "This contact's records did not check out.",
            "Nothing was sent.",
        ),
        SendFault::OwnAccount => (
            Tone::Danger,
            "That is your own account.",
            "Nothing was sent.",
        ),
        SendFault::DeviceRemoved => (
            Tone::Danger,
            "This device was removed from your account.",
            "Nothing can be sent from it any more.",
        ),
        SendFault::Paused => (
            Tone::Danger,
            "Sending is paused.",
            "The keys of this contact changed. Compare the number first.",
        ),
        SendFault::TooLong => (
            Tone::Warn,
            "This message is too long.",
            "Shorten it, then send.",
        ),
        SendFault::Empty => (
            Tone::Warn,
            "There is nothing to send.",
            "Type a message, then send.",
        ),
        SendFault::Busy => (
            Tone::Warn,
            "Not sent yet.",
            "Pigeon Swarm was busy. Try again.",
        ),
        SendFault::Closed => (
            Tone::Danger,
            "Your account is closed.",
            "Start Pigeon Swarm again.",
        ),
        SendFault::Unclassified => (Tone::Warn, "Not sent.", "Try again."),
    };
    NamedNotice {
        tone,
        title: Framed::plain(title),
        text: Framed::plain(text),
    }
}
