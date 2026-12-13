// SPDX-License-Identifier: AGPL-3.0-only
//! The user bar at the foot of the side column: the own avatar and name, the
//! state of the link to the node, and the settings button.

use dioxus::prelude::*;

use super::avatar::{Avatar, AvatarSize, initial_of};
use super::icon::{Icon, IconName, IconSize};
use super::untrusted::Untrusted;
use super::user_colour::UserColour;
use crate::text::{Message, UserText};

/// How the link to the node stands, for the colour of the dot. The words of
/// the status carry it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTone {
    /// The account is open and the node answers.
    Up,
    /// The account opens.
    Waiting,
    /// The node does not answer, or the account cannot be used.
    Down,
}

impl LinkTone {
    /// The class of the status line.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Up => "user-bar-status up",
            Self::Waiting => "user-bar-status waiting",
            Self::Down => "user-bar-status down",
        }
    }
}

/// The user bar. `name` is the own name as text the client did not write;
/// the settings button submits the form `settings_form` and is described by
/// the marker `settings_marker`. `colour` is the own colour, once the own
/// account is known: it fills the avatar.
#[component]
pub fn UserBar(
    name: UserText,
    status: Message,
    tone: LinkTone,
    settings_form: &'static str,
    settings_label: Message,
    settings_marker: &'static str,
    #[props(default)] colour: Option<UserColour>,
) -> Element {
    rsx! {
        div { class: "user-bar",
            Avatar { initial: initial_of(&name), size: AvatarSize::Px32, colour }
            div { class: "user-bar-who",
                p { class: "user-bar-name",
                    Untrusted { text: name }
                }
                p { class: tone.class(),
                    span { class: "status-dot", "aria-hidden": "true" }
                    span { "{status}" }
                }
            }
            button {
                r#type: "submit",
                class: "icon-button",
                form: settings_form,
                "aria-label": settings_label,
                "aria-disabled": "true",
                "aria-describedby": settings_marker,
                Icon { name: IconName::Sliders, size: IconSize::Px24 }
            }
        }
    }
}
