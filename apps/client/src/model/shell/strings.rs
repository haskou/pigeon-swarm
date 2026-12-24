// SPDX-License-Identifier: AGPL-3.0-only
//! Which words each state of the shell shows, as keys.
//!
//! The words are the messages of `messages/en/shell.ftl`; a key names one
//! ([`crate::text::shell`]). A text is picked by the variant of a typed state; no text is built
//! from a value in code. The one value that reaches a message is the count of unreadable contacts:
//! a number, never a name. A username of the user or the address of a node has a place in a message
//! of its own ([`Line::Named`]) and the screen puts it there; the name of another person has none.

use crate::model::first_run::strings::{NotBuilt, Notice, Tone};
use crate::port::chat::{LinkState, StartFault};
use crate::text::arguments::Counted;
use crate::text::profile::not_built as profile_not_built;
use crate::text::requests::not_built as requests_not_built;
use crate::text::shell::{add as add_text, home, link, name, not_built, notice};
use crate::text::{Key, Named, NoArgs};

use super::Link;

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

/// One line of a notice: a message with no name, or one with the place of a
/// text the client did not write, which the screen puts there. That text is the
/// username of the user or the address of a node, never the name of another
/// person: a name can read as a sentence of the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// A message with no name in it.
    Plain(Key<NoArgs>),
    /// A message with the place of a username of the user or of an address.
    Named(Key<Named>),
}

/// A notice that may hold a username of the user, or the address of a node, in
/// its title or its sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonNotice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: Line,
    /// Its sentence.
    pub text: Line,
}

impl PersonNotice {
    /// A notice with the title `title` and the sentence `text`.
    #[must_use]
    pub const fn new(tone: Tone, title: Line, text: Line) -> Self {
        Self { tone, title, text }
    }

    /// A notice with neither.
    #[must_use]
    pub const fn plain(notice: Notice) -> Self {
        Self::new(
            notice.tone,
            Line::Plain(notice.title),
            Line::Plain(notice.text),
        )
    }
}

/// The note under the box that says who a dialog is about: a name proves
/// nothing, and how to ask for the account number.
pub const NAMES_NOTE: Notice = Notice::info(add_text::NOT_UNIQUE_TITLE, name::ASK);

/// The note of a username that is not published.
pub const NOT_PUBLISHED: Notice = Notice::warn(home::NOT_PUBLISHED_TITLE, home::NOT_PUBLISHED_TEXT);

/// The notice over the messages of senders this device cannot name yet. Not
/// in the design. It points at the card, the way to add a person that is
/// built.
pub const UNNAMED: Notice = Notice::info(notice::UNNAMED_TITLE, notice::UNNAMED_TEXT);

/// The account is closed, as the notices of the shell say it with a full stop.
/// Not in the design.
pub const CLOSED: Notice = Notice::danger(notice::CLOSED_DOT_TITLE, notice::START_AGAIN_TEXT);

/// The node did not answer (find sheet, Transport).
pub const TRANSPORT: Notice = Notice::warn(notice::TRANSPORT_TITLE, notice::TRANSPORT_TEXT);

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
        Link::OpenFailed(StartFault::NotOpen | StartFault::Refused | StartFault::Unclassified) => {
            link::NOT_CONNECTED
        }
    }
}

/// The words of the state `state` of an open link.
#[must_use]
pub const fn link_state(state: LinkState) -> Key<NoArgs> {
    match state {
        LinkState::Connected => link::CONNECTED,
        LinkState::Unreachable => link::UNREACHABLE,
        LinkState::DeviceRemoved => link::DEVICE_REMOVED,
        LinkState::Closed => link::CLOSED,
    }
}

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
        StartFault::DeviceRemoved => Notice::danger(
            notice::OPEN_DEVICE_REMOVED_TITLE,
            notice::OPEN_DEVICE_REMOVED_TEXT,
        ),
        StartFault::Closed => Notice::danger(notice::CLOSED_TITLE, notice::START_AGAIN_TEXT),
    }
}

/// The values of the line under the chat rows when the store holds contacts
/// this device cannot read, for [`crate::text::shell::side::UNREADABLE`]. `count` is the only
/// value in it.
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

/// The messages a request came with: the account library keeps none of them
/// for the client yet, so the page cannot say whether there were any.
pub const REQUEST_TEXTS: NotBuilt = NotBuilt {
    what: requests_not_built::TEXTS,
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
pub const NOT_BUILT: [NotBuilt; 15] = [
    chat::DELIVERED,
    SCAN,
    KEYS_DEVICES,
    BLOCK,
    SETTINGS_PAGES,
    PREVIEWS,
    UNREADABLE_RESET,
    REQUEST_TEXTS,
    NODES_FILE,
    NODES_ADMIN,
    NODES_CLOSED,
    LINK_DEVICE,
    REMOVE_DEVICE,
    UPLOAD_PICTURE,
    RECEIVED_PICTURE,
];
