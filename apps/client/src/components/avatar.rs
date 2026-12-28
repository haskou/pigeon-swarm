// SPDX-License-Identifier: AGPL-3.0-only
//! The avatar: the first character of a name on a flat fill.
//!
//! No picture: an image a contact sent is never drawn (SEC-52). The fill is
//! the person's colour when the account is known ([`UserColour`]),
//! else the fill of the style sheet. The circle is hidden from assistive
//! technology; the name beside it is read instead.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use super::user_colour::UserColour;
use crate::text::UserText;
use crate::text::names::first_visible;

/// The drawn size of an avatar, in px.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvatarSize {
    /// 32 px: the user bar.
    Px32,
    /// 40 px: a chat row.
    Px40,
    /// 52 px: the panel of a message request.
    Px52,
    /// 84 px: the card over an empty conversation.
    Px84,
}

impl AvatarSize {
    /// The classes of the style sheet for this size.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Px32 => "avatar avatar-32",
            Self::Px40 => "avatar avatar-40",
            Self::Px52 => "avatar avatar-52",
            Self::Px84 => "avatar avatar-84",
        }
    }
}

/// The character an avatar shows for the name `name`: its first visible
/// character, in upper case; `#` for a name with none.
#[must_use]
pub fn initial_of(name: &UserText) -> UserText {
    UserText::new(
        first_visible(name.as_str()).map_or_else(|| "#".to_owned(), |c| c.to_uppercase().collect()),
    )
}

/// An avatar with the initial `initial`, filled with the darker shade of
/// `colour`: a named style property, which the page script sets through the
/// style object of the element.
#[component]
pub fn Avatar(
    initial: UserText,
    size: AvatarSize,
    #[props(default)] colour: Option<UserColour>,
) -> Element {
    match colour {
        Some(colour) => rsx! {
            span {
                class: size.class(),
                "aria-hidden": "true",
                background_color: colour.fill().css(),
                "{initial.as_str()}"
            }
        },
        None => rsx! {
            span { class: size.class(), "aria-hidden": "true", "{initial.as_str()}" }
        },
    }
}

/// The avatar of a person with no name: the mark of a person in the place of
/// an initial, on the same fill.
#[component]
pub fn NamelessAvatar(size: AvatarSize, colour: UserColour) -> Element {
    rsx! {
        span {
            class: size.class(),
            "aria-hidden": "true",
            background_color: colour.fill().css(),
            Icon { name: IconName::User, size: IconSize::Px20 }
        }
    }
}
