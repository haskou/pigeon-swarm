// SPDX-License-Identifier: AGPL-3.0-only
//! Which words each state of the shell shows, as keys.
//!
//! The words are the messages of `messages/en/shell.ftl`; a key names one
//! ([`crate::text::shell`]). A text is picked by the variant of a typed state; no text is built
//! from a value in code. The values that reach a message are counts, places of a group and amounts
//! of memory: numbers, never a name. A username of the user or the address of a node has a place in
//! a message of its own ([`Line`](crate::text::look::Line)) and the screen puts it there; the name
//! of another person has none.

use crate::model::account_at;
use crate::model::first_run::strings::{NotBuilt, Notice};
use crate::model::username_words::DEVICE_REMOVED;
use crate::port::chat::{LinkState, StartFault};
use crate::text::arguments::Counted;
use crate::text::profile::not_built as profile_not_built;
use crate::text::shell::{add as add_text, home, link, name, not_built, notice};
use crate::text::{Key, NoArgs};

use super::{Link, NoteSays};
pub use crate::model::username_words::{CLOSED, TRANSPORT};

pub mod account;
pub mod add;
pub mod alias;
pub mod chat;
pub mod delete;
pub mod history;
pub mod language;
pub mod nodes;
pub mod password;
pub mod profile;
pub mod requests;
pub mod security;
pub mod trust;
pub mod username;

/// The note under the box that says who a dialog is about: a name proves
/// nothing, and how to ask for the account number.
const NAMES_NOTE: Notice = Notice::info(add_text::NOT_UNIQUE_TITLE, name::ASK);

/// The same note when another contact has a name that looks equal.
pub const SHARED_NAME: Notice = Notice::warn(name::SHARED_TITLE, name::ASK);

/// The note of a question about one account in each of its states. All of them
/// are laid out at once, so a change of the note moves no button.
pub const NAME_NOTES: [(NoteSays, Notice); 3] = [
    (NoteSays::Plain, NAMES_NOTE),
    (NoteSays::Shared, SHARED_NAME),
    (NoteSays::Late, Notice::warn(name::LATE_TITLE, name::ASK)),
];

/// The note of a username that is not published.
pub const NOT_PUBLISHED: Notice = Notice::warn(home::NOT_PUBLISHED_TITLE, home::NOT_PUBLISHED_TEXT);

/// The notice over the messages of senders this device cannot name yet. Not
/// in the design. It points at the card, the way to add a person that is
/// built.
pub const UNNAMED: Notice = Notice::info(notice::UNNAMED_TITLE, notice::UNNAMED_TEXT);

/// The status line of the user bar for the link `link`. Not in the design,
/// but `Connected`.
#[must_use]
pub const fn status(link: Link) -> Key<NoArgs> {
    match link {
        Link::Opening => link::CONNECTING,
        Link::Open(state) => link_state(state),
        Link::OpenFailed(StartFault::Unreachable) => link_state(LinkState::Unreachable),
        Link::OpenFailed(StartFault::DeviceRemoved) => link_state(LinkState::DeviceRemoved),
        Link::OpenFailed(StartFault::Closed) => link_state(LinkState::Closed),
        Link::OpenFailed(
            StartFault::NotOpen
            | StartFault::Refused
            | StartFault::RegistrationClosed
            | StartFault::Unclassified,
        ) => link::NOT_CONNECTED,
    }
}

/// The words of the state `state` of an open link.
#[must_use]
pub const fn link_state(state: LinkState) -> Key<NoArgs> {
    match state {
        LinkState::Connected => link::CONNECTED,
        LinkState::Partly => link::PARTLY,
        LinkState::Unreachable => link::UNREACHABLE,
        LinkState::DeviceRemoved => link::DEVICE_REMOVED,
        LinkState::Closed => link::CLOSED,
    }
}

/// The node hands over only a part of the messages. It gives no reason: a node
/// that refuses the queue for first messages proves nothing about the account.
/// Not in the design.
pub const PARTLY: Notice = Notice::warn(notice::PARTLY_TITLE, notice::PARTLY_TEXT);

/// Why the account did not open. Not in the design, but the node that does
/// not answer (CA-06).
#[must_use]
pub const fn start_fault(fault: StartFault) -> Notice {
    match fault {
        StartFault::NotOpen => {
            Notice::danger(notice::OPEN_NOT_OPEN_TITLE, notice::OPEN_NOT_OPEN_TEXT)
        }
        StartFault::Unreachable => Notice::warn(
            notice::OPEN_UNREACHABLE_TITLE,
            notice::OPEN_UNREACHABLE_TEXT,
        ),
        StartFault::Refused | StartFault::Unclassified => {
            Notice::danger(notice::OPEN_REFUSED_TITLE, notice::TRY_AGAIN_TEXT)
        }
        StartFault::RegistrationClosed => account_at::CLOSED,
        StartFault::DeviceRemoved => DEVICE_REMOVED,
        StartFault::Closed => Notice::danger(notice::CLOSED_TITLE, notice::START_AGAIN_TEXT),
    }
}

/// The values of the lines for what this device cannot read: under the chat rows
/// the contacts ([`crate::text::shell::side::UNREADABLE`]) and the chats
/// ([`crate::text::shell::side::UNREADABLE_CHATS`]), and in a chat the messages that
/// were not sent ([`crate::text::shell::chat::UNSENT_UNREADABLE`]). `count` is the
/// only value in them.
#[must_use]
pub fn unreadable(count: usize) -> Counted {
    Counted {
        count: u64::try_from(count).unwrap_or(u64::MAX),
    }
}

/// The settings page that is not built yet: the networks.
pub const SETTINGS_PAGES: NotBuilt = NotBuilt {
    what: not_built::SETTINGS_PAGES,
};

/// The last message and time of each chat row of a removed device.
pub const PREVIEWS: NotBuilt = NotBuilt {
    what: not_built::PREVIEWS,
};

/// Resetting a contact this device cannot read.
pub const UNREADABLE_RESET: NotBuilt = NotBuilt {
    what: not_built::UNREADABLE_RESET,
};

/// "Scan a code".
pub const SCAN: NotBuilt = NotBuilt {
    what: not_built::SCAN,
};

/// The keys and devices of a contact: the account library lists no devices
/// of a contact yet.
pub const KEYS_DEVICES: NotBuilt = NotBuilt {
    what: not_built::KEYS_DEVICES,
};

/// Blocking a contact.
pub const BLOCK: NotBuilt = NotBuilt {
    what: not_built::BLOCK,
};

/// Choosing the file that holds the address of a node, on the Nodes page.
pub const NODES_FILE: NotBuilt = NotBuilt {
    what: not_built::NODES_FILE,
};

/// Managing a node the person runs, on the Nodes page.
pub const NODES_ADMIN: NotBuilt = NotBuilt {
    what: not_built::NODES_ADMIN,
};

/// Saying that a node takes no new accounts, when the person chooses it as
/// entry node: that is known only after joining it, which the page does not do.
pub const NODES_CLOSED: NotBuilt = NotBuilt {
    what: not_built::NODES_CLOSED,
};

/// Linking a new device to the account, on the Devices page.
pub const LINK_DEVICE: NotBuilt = NotBuilt {
    what: not_built::LINK_DEVICE,
};

/// Removing a device of the account, on the Devices page.
pub const REMOVE_DEVICE: NotBuilt = NotBuilt {
    what: not_built::REMOVE_DEVICE,
};

/// Choosing, changing and removing a picture of the own profile.
pub const UPLOAD_PICTURE: NotBuilt = NotBuilt {
    what: profile_not_built::CHOOSE_PICTURE,
};

/// Showing the picture of a profile: the client never decodes a picture.
pub const RECEIVED_PICTURE: NotBuilt = NotBuilt {
    what: profile_not_built::RECEIVED_PICTURE,
};

/// Every part of the shell that is not built yet.
pub const NOT_BUILT: [NotBuilt; 13] = [
    SCAN,
    KEYS_DEVICES,
    BLOCK,
    SETTINGS_PAGES,
    PREVIEWS,
    UNREADABLE_RESET,
    NODES_FILE,
    NODES_ADMIN,
    NODES_CLOSED,
    LINK_DEVICE,
    REMOVE_DEVICE,
    UPLOAD_PICTURE,
    RECEIVED_PICTURE,
];
