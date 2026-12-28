// SPDX-License-Identifier: AGPL-3.0-only
//! The icons of the first-run screens.
//!
//! Each icon is one path on a 24 by 24 grid, drawn with a 2 px stroke and round
//! caps and joins. The path data is the table of `design/client/_nest/icons.py`,
//! copied, but for [`IconName::Card`], which was drawn for this file; the stroke
//! is set by the class `icon` of the style sheet. An icon is decoration:
//! assistive technology does not see it, and the text beside it carries the
//! meaning.

use dioxus::prelude::*;

/// Which icon to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconName {
    /// A circle with an exclamation mark: a warning or an error.
    Alert,
    /// An arrow that points left: back.
    Back,
    /// A tool: a part that is not built yet.
    Build,
    /// A tick.
    Check,
    /// A chevron that points right.
    Chevron,
    /// A chevron that points down: the end of a chat.
    Down,
    /// A computer screen.
    Device,
    /// A circle with the letter i: information.
    Info,
    /// A key.
    Key,
    /// Two chain links: an invite.
    Link,
    /// A padlock.
    Lock,
    /// Two stacked machines: a node.
    Server,
    /// A shield with a tick.
    Shield,
    /// A cross: close.
    Close,
    /// A plus: add.
    Plus,
    /// Three sliders: settings.
    Sliders,
    /// A clock face: waiting.
    Clock,
    /// A globe: a public network.
    Globe,
    /// A window with a side panel: the details beside a chat.
    Panel,
    /// Two turning arrows: try again.
    Retry,
    /// A paper plane: send.
    Send,
    /// A card with a person and two lines of text on it: a contact card.
    Card,
    /// An open tray: the message requests.
    Inbox,
    /// A head and shoulders: a person with no name.
    User,
}

impl IconName {
    /// Every icon, for a test that walks them.
    pub const ALL: [Self; 24] = [
        Self::Alert,
        Self::Back,
        Self::Build,
        Self::Check,
        Self::Chevron,
        Self::Down,
        Self::Device,
        Self::Info,
        Self::Key,
        Self::Lock,
        Self::Server,
        Self::Shield,
        Self::Close,
        Self::Link,
        Self::Plus,
        Self::Sliders,
        Self::Clock,
        Self::Globe,
        Self::Panel,
        Self::Retry,
        Self::Send,
        Self::Card,
        Self::Inbox,
        Self::User,
    ];

    /// The path data of the icon.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Alert => "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M12 8v4M12 16h.01",
            Self::Back => "M19 12H5M12 19l-7-7 7-7",
            Self::Build => "M10.5 7.5 L14 4 L20 10 L16.5 13.5 Z M13.5 10.5 L5 19",
            Self::Check => "M5 12.5 l4.5 4.5 9.5-9.5",
            Self::Chevron => "M9 6 l6 6-6 6",
            Self::Down => "M6 9 l6 6 6-6",
            Self::Device => {
                "M4 4h16a2 2 0 0 1 2 2v9a2 2 0 0 1 -2 2h-16a2 2 0 0 1 -2 -2v-9a2 2 0 0 1 2 -2z M8 21h8M12 17v4"
            }
            Self::Info => "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M12 16v-4M12 8h.01",
            Self::Key => {
                "M3 15.5a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0 -9 0z M10.7 12.3 l9.3-9.3M17 6l3 3M14 9l2 2"
            }
            Self::Lock => {
                "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-7a2 2 0 0 1 2 -2z M7 11V7a5 5 0 0 1 10 0v4"
            }
            Self::Server => {
                "M4 3h16a2 2 0 0 1 2 2v4a2 2 0 0 1 -2 2h-16a2 2 0 0 1 -2 -2v-4a2 2 0 0 1 2 -2z M4 13h16a2 2 0 0 1 2 2v4a2 2 0 0 1 -2 2h-16a2 2 0 0 1 -2 -2v-4a2 2 0 0 1 2 -2z M6 7h.01M6 17h.01"
            }
            Self::Shield => "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12 l2 2 4-4",
            Self::Close => "M18 6 6 18M6 6l12 12",
            Self::Link => {
                "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"
            }
            Self::Plus => "M5 12h14M12 5v14",
            Self::Sliders => {
                "M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"
            }
            Self::Clock => "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M12 6v6l4 2",
            Self::Globe => {
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0z M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"
            }
            Self::Panel => {
                "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-14a2 2 0 0 1 2 -2z M15 3v18"
            }
            Self::Retry => {
                "M23 4v6h-6M1 20v-6h6 M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.600 4.400A9 9 0 0 0 20.500 15"
            }
            Self::Send => "M22 2 l-7 20-4-9-9-4 20-7zM22 2 11 13",
            Self::Card => {
                "M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-16a2 2 0 0 1 -2 -2v-12a2 2 0 0 1 2 -2z M6 9.5a2 2 0 1 0 4 0a2 2 0 1 0 -4 0z M5.500 16a2.500 2.500 0 0 1 5 0 M14.500 10h3.500M14.500 14h3.500"
            }
            Self::Inbox => {
                "M22 12h-6l-2 3h-4l-2-3H2 M5.500 5.100 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.500-6.900A2 2 0 0 0 16.800 4H7.200a2 2 0 0 0-1.700 1.100z"
            }
            Self::User => {
                "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M8 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0z"
            }
        }
    }
}

/// The drawn size of an icon, in px. The sizes are the ones the design uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconSize {
    /// 13 px: inside a chip.
    Px13,
    /// 14 px: the not-built marker, the tick of a checkbox.
    Px14,
    /// 16 px: the chevron of a choice row.
    Px16,
    /// 17 px: inside a notice.
    Px17,
    /// 20 px: the node row.
    Px20,
    /// 22 px: a choice row, the badge of a marker panel.
    Px22,
    /// 24 px: an icon button.
    Px24,
    /// 28 px: the done mark.
    Px28,
}

impl IconSize {
    /// The classes of the style sheet for this size.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Px13 => "icon icon-13",
            Self::Px14 => "icon icon-14",
            Self::Px16 => "icon icon-16",
            Self::Px17 => "icon icon-17",
            Self::Px20 => "icon icon-20",
            Self::Px22 => "icon icon-22",
            Self::Px24 => "icon",
            Self::Px28 => "icon icon-28",
        }
    }
}

/// One icon, in the colour of the text around it.
#[component]
pub fn Icon(name: IconName, size: IconSize) -> Element {
    rsx! {
        svg { class: size.class(), view_box: "0 0 24 24", "aria-hidden": "true",
            path { d: name.path() }
        }
    }
}
