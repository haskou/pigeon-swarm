// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the shell, each typed state with its text.
//!
//! Taken from the approved design where it draws them; the rest are marked
//! "not in the design" and wait for a copy review. The one text built from a
//! value is the count of unreadable contacts: a number, never a name.

use crate::model::first_run::strings::{NotBuilt, Notice, Tone};
use crate::port::chat::{LinkState, StartFault};
use crate::todo_card;

use super::Link;

pub mod add;
pub mod chat;
pub mod trust;

/// A sentence with a name in it: the words before the name and, when the
/// name is in it, the words after. The screen draws the name isolated
/// between the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framed {
    /// The words before the name, or the whole sentence.
    pub before: &'static str,
    /// The words after the name; `None` for a sentence with no name.
    pub after: Option<&'static str>,
}

impl Framed {
    /// A sentence with no name.
    #[must_use]
    pub const fn plain(text: &'static str) -> Self {
        Self {
            before: text,
            after: None,
        }
    }

    /// A sentence with the name between `before` and `after`.
    #[must_use]
    pub const fn named(before: &'static str, after: &'static str) -> Self {
        Self {
            before,
            after: Some(after),
        }
    }
}

/// A notice with a name in its title or its sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedNotice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: Framed,
    /// Its sentence.
    pub text: Framed,
}

/// "Home": the name of the button of the left bar.
pub const HOME: &str = "Home";
/// The title of the section of the side column.
pub const DIRECT_MESSAGES: &str = "Direct messages";
/// The name of the button beside it.
pub const NEW_MESSAGE: &str = "New message";
/// The side column with no chat.
pub const NO_CHATS: &str = "No chats yet.";
/// The name of the settings button of the user bar.
pub const USER_SETTINGS: &str = "User settings";
/// The own name, when the account has none. Not in the design.
pub const NO_OWN_NAME: &str = "You";
/// The title of the empty home.
pub const QUIET_TITLE: &str = "It is quiet in here";
/// The sentence of the empty home.
pub const QUIET_BODY: &str =
    "Add someone to start talking. Send them your invite, or look them up by username.";
/// The primary button of the home.
pub const ADD_CONTACT: &str = "Add a contact";
/// The second button of the home.
pub const SHARE_INVITE: &str = "Share my invite";
/// The button under the note of a username that is not published.
pub const PUBLISH_USERNAME: &str = "Publish my username";
/// The side column when the contacts could not be read again. Not in the
/// design.
pub const CONTACTS_FAULT: &str = "Your contacts could not be read.";
/// "Try again", after an open that failed.
pub const TRY_AGAIN: &str = "Try again";

/// The note of a username that is not published.
pub const NOT_PUBLISHED: Notice = Notice {
    tone: Tone::Warn,
    title: "Your username is not published",
    text: "Nobody can look you up by username until you publish it. People can still add you with your contact card.",
};

/// The notice over the messages of senders this device cannot name yet. Not
/// in the design. It points at the card: a contact added by username cannot
/// be written to yet (ruling G1).
pub const UNNAMED: Notice = Notice {
    tone: Tone::Info,
    title: "A message from someone this app cannot name yet",
    text: "It is not kept after you close the app. To talk, ask the sender for their contact card and add it.",
};

/// The status line of the user bar for the link `link`. Not in the design,
/// but `Connected`.
#[must_use]
pub const fn status(link: Link) -> &'static str {
    match link {
        Link::Opening => "Connecting…",
        Link::Open(state) => link_state(state),
        Link::OpenFailed(StartFault::Unreachable) => link_state(LinkState::Unreachable),
        Link::OpenFailed(StartFault::DeviceRemoved) => link_state(LinkState::DeviceRemoved),
        Link::OpenFailed(StartFault::Closed) => link_state(LinkState::Closed),
        Link::OpenFailed(StartFault::NotOpen | StartFault::Refused | StartFault::Unclassified) => {
            "Not connected"
        }
    }
}

/// The words of the state `state` of an open link.
#[must_use]
pub const fn link_state(state: LinkState) -> &'static str {
    match state {
        LinkState::Connected => "Connected",
        LinkState::Unreachable => "Cannot reach your node",
        LinkState::DeviceRemoved => "This device was removed from your account",
        LinkState::Closed => "Your account is closed. Start Pigeon Swarm again.",
    }
}

/// Why the account did not open. Not in the design, but the node that does
/// not answer (CA-06).
#[must_use]
pub const fn start_fault(fault: StartFault) -> Notice {
    match fault {
        StartFault::NotOpen => Notice {
            tone: Tone::Danger,
            title: "Your account is not open",
            text: "Close Pigeon Swarm and start it again with a new profile folder.",
        },
        StartFault::Unreachable => Notice {
            tone: Tone::Warn,
            title: "Cannot reach this node",
            text: "Check the address and your internet connection, then try again.",
        },
        StartFault::Refused | StartFault::Unclassified => Notice {
            tone: Tone::Danger,
            title: "Your node did not open your inbox",
            text: "Try again.",
        },
        StartFault::DeviceRemoved => Notice {
            tone: Tone::Danger,
            title: "This device was removed from your account",
            text: "Close Pigeon Swarm. This device cannot use the account any more.",
        },
        StartFault::Closed => Notice {
            tone: Tone::Danger,
            title: "Your account is closed",
            text: "Start Pigeon Swarm again.",
        },
    }
}

/// The line under the chat rows when the store holds contacts this device
/// cannot read. `count` is the only value in it.
#[must_use]
pub fn unreadable(count: usize) -> String {
    if count == 1 {
        "1 contact cannot be read on this device".to_owned()
    } else {
        format!("{count} contacts cannot be read on this device")
    }
}

/// A search by the full username, with the part after the `#`: the account
/// library has no reader for that part yet.
pub const FULL_HANDLE: NotBuilt = NotBuilt {
    card: todo_card!("PS-1791"),
    what: "Searching by full username",
};

/// "Publish my username".
pub const PUBLISH_FLOW: NotBuilt = NotBuilt {
    card: todo_card!("PS-1822"),
    what: "Publishing your username",
};

/// The user settings.
pub const SETTINGS: NotBuilt = NotBuilt {
    card: todo_card!("PS-1827"),
    what: "Your account, devices, security and node",
};

/// The last message and time of each chat row.
pub const PREVIEWS: NotBuilt = NotBuilt {
    card: todo_card!("PS-1826"),
    what: "The last message and time of each chat",
};

/// The contacts of earlier sessions: the account library has no read of the
/// stored contact list yet, so the list holds the contacts of this session.
pub const STORED_CONTACTS: NotBuilt = NotBuilt {
    card: todo_card!("PS-1815"),
    what: "Contacts from earlier sessions",
};

/// Resetting a contact this device cannot read.
pub const UNREADABLE_RESET: NotBuilt = NotBuilt {
    card: todo_card!("PS-1790"),
    what: "Resetting an unreadable contact",
};

/// Accepting a first message from a sender this device cannot name.
pub const REQUESTS: NotBuilt = NotBuilt {
    card: todo_card!("PS-1825"),
    what: "Message requests",
};

/// The own card as a QR code.
pub const QR_CODE: NotBuilt = NotBuilt {
    card: todo_card!("PS-1823"),
    what: "Your card as a QR code",
};

/// "Scan a code".
pub const SCAN: NotBuilt = NotBuilt {
    card: todo_card!("PS-1839"),
    what: "Scanning a code",
};

/// The keys and devices of a contact: the account library lists no devices
/// of a contact yet.
pub const KEYS_DEVICES: NotBuilt = NotBuilt {
    card: todo_card!("PS-1824"),
    what: "Keys and devices of a contact",
};

/// Renaming a contact: the account library has no call for it yet.
pub const RENAME: NotBuilt = NotBuilt {
    card: todo_card!("PS-1824"),
    what: "Renaming a contact",
};

/// Deleting a contact: the account library call is not built yet.
pub const DELETE: NotBuilt = NotBuilt {
    card: todo_card!("PS-1794"),
    what: "Deleting a contact",
};

/// Blocking a contact.
pub const BLOCK: NotBuilt = NotBuilt {
    card: todo_card!("PS-504"),
    what: "Blocking a contact",
};

/// Every part of the shell that is not built yet.
pub const NOT_BUILT: [NotBuilt; 15] = [
    FULL_HANDLE,
    chat::HELD_ONLY,
    chat::DELIVERED,
    QR_CODE,
    SCAN,
    KEYS_DEVICES,
    RENAME,
    DELETE,
    BLOCK,
    PUBLISH_FLOW,
    SETTINGS,
    PREVIEWS,
    STORED_CONTACTS,
    UNREADABLE_RESET,
    REQUESTS,
];
