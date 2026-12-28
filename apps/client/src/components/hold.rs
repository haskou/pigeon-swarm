// SPDX-License-Identifier: AGPL-3.0-only
//! The hold of a conversation: the place where the view stood before text was
//! added under it.
//!
//! - A scroll box at its end follows it. So the page gives the box one place to
//!   snap to, as far above the end as all that was added is high.
//! - The style sheet measures, no script does. Each run of added text has a
//!   size, taken from where the run starts to where it ends, and a step as high
//!   as that size. The steps stand on each other from the end up, and the place
//!   stands on the last one.
//! - A run can change how high a message beside it is, for the name at that
//!   message goes or comes. The style sheet measures the name too, where it is
//!   drawn now.
//! - All of it is empty, hidden and out of the flow, and it is in the page for
//!   one answer of the end mark.

use dioxus::prelude::*;

use super::untrusted::classes;

/// A run of text that was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// More of one message. With all of it drawn the box of the client under
    /// it went away, so the height of the box is taken off.
    Text {
        /// All of the message is drawn.
        whole: bool,
    },
    /// Messages of the history.
    Stored,
    /// Messages kept for this session only.
    Session,
}

/// What a run did to the name at a message beside it that was there before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameMove {
    /// The name went away: that message is lower than it was.
    Gone,
    /// The name came: that message is higher than it was.
    Come,
}

impl NameMove {
    const fn class(self) -> &'static str {
        match self {
            Self::Gone => "name-gone",
            Self::Come => "name-come",
        }
    }
}

impl Added {
    /// The class of the drawn line of the name that says how high the one is
    /// that went or came beside this run; more of a message moves none.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Text { .. } => None,
            Self::Stored => Some("stored-name"),
            Self::Session => Some("session-name"),
        }
    }

    /// The class of the element where the run starts: its first one, or for
    /// more of a message the last one that was there before.
    #[must_use]
    pub const fn from(self) -> &'static str {
        match self {
            Self::Text { .. } => "added-from",
            Self::Stored => "stored-from",
            Self::Session => "session-from",
        }
    }

    /// The class of the element where the run ends.
    #[must_use]
    pub const fn to(self) -> &'static str {
        match self {
            Self::Text { .. } => "added-to",
            Self::Stored => "stored-to",
            Self::Session => "session-to",
        }
    }

    const fn size(self) -> &'static str {
        match self {
            Self::Text { .. } => "added-size",
            Self::Stored => "added-size stored",
            Self::Session => "added-size session",
        }
    }

    const fn step(self) -> &'static str {
        match self {
            Self::Text { whole: false } => "added-step text",
            Self::Text { whole: true } => "added-step text whole",
            Self::Stored | Self::Session => "added-step",
        }
    }
}

/// The size of the run `added` and its step. It stands after the run, and
/// before the one [`HoldPlace`] of the page. `name` says that
/// the name at a message beside the run went or came: the step is lower or
/// higher by the height of it.
#[component]
pub fn AddedSize(added: Added, #[props(default)] name: Option<NameMove>) -> Element {
    rsx! {
        div {
            class: classes([Some(added.size()), name.map(NameMove::class)]),
            "aria-hidden": "true",
        }
        div { class: added.step(), "aria-hidden": "true" }
    }
}

/// The place the scroll box snaps to, on the last step before it.
#[component]
pub fn HoldPlace() -> Element {
    rsx! {
        div { class: "hold-place", "aria-hidden": "true" }
    }
}
