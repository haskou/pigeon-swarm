// SPDX-License-Identifier: AGPL-3.0-only
//! The user bar at the foot of the side column: the own avatar and name, the
//! state of the link to the node, and the user menu it opens.
//!
//! The whole bar is one button. It opens a native popover over the bar with
//! two rows, "User settings" and "Lock". The browser keeps the popover: Esc
//! and a click outside close it and the focus goes back to the bar, with no
//! key or click listener (see [`super`]). Each row is the submit button of a
//! form of its own, like every other control of the shell.
//!
//! Not built yet: the arrow keys, Home and End do not move between the rows
//! (they need a key listener); Tab does. For the same reason the popover has no
//! `menu` role, which promises the arrow keys.

use dioxus::prelude::*;

use super::avatar::{Avatar, AvatarSize, initial_of};
use super::icon::{Icon, IconName, IconSize};
use super::untrusted::Untrusted;
use super::user_colour::UserColour;
use crate::text::{Message, UserText};

/// The id of the user menu: the target of the bar.
pub const MENU_ID: &str = "user-menu";

/// The id of the status line, which describes the bar.
pub const STATUS_ID: &str = "user-bar-status";

/// How the link to the node stands, for the colour of the dot. The words of
/// the status carry it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTone {
    /// The account is open and the node answers.
    Up,
    /// The account opens, or the node hands over only a part of the messages.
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

/// A row of the user menu: the id of its form, its icon and its words.
#[derive(Debug, Clone, PartialEq)]
pub struct MenuRow {
    /// The id of the form the row submits.
    pub form: &'static str,
    /// The icon in front of the words.
    pub icon: IconName,
    /// The words of the row.
    pub label: Message,
}

/// The user bar. `name` is the own name as text the client did not write;
/// `label` names the bar and its menu. `settings` and `lock` are the two
/// rows of the menu. `colour` is the own colour, once the own account is
/// known: it fills the avatar.
#[component]
pub fn UserBar(
    name: UserText,
    status: Message,
    tone: LinkTone,
    label: Message,
    settings: MenuRow,
    lock: MenuRow,
    #[props(default)] colour: Option<UserColour>,
) -> Element {
    rsx! {
        button {
            r#type: "button",
            class: "user-bar",
            "popovertarget": MENU_ID,
            "aria-label": label.clone(),
            "aria-describedby": STATUS_ID,
            Avatar { initial: initial_of(&name), size: AvatarSize::Px32, colour }
            div { class: "user-bar-who",
                p { class: "user-bar-name",
                    Untrusted { text: name }
                }
                p { class: tone.class(), id: STATUS_ID,
                    span { class: "status-dot", "aria-hidden": "true" }
                    span { "{status}" }
                }
            }
            span { class: "user-bar-mark",
                Icon { name: IconName::More, size: IconSize::Px24 }
            }
        }
        div {
            id: MENU_ID,
            class: "user-menu",
            "popover": "auto",
            role: "group",
            "aria-label": label,
            MenuRowButton { row: settings, first: true }
            div { class: "user-menu-line", role: "separator" }
            MenuRowButton { row: lock, first: false }
        }
    }
}

/// One row of the menu. The first row takes the focus when the menu opens.
#[component]
fn MenuRowButton(row: MenuRow, first: bool) -> Element {
    rsx! {
        button {
            r#type: "submit",
            class: "user-menu-row",
            form: row.form,
            autofocus: first,
            Icon { name: row.icon, size: IconSize::Px24 }
            span { "{row.label}" }
        }
    }
}
