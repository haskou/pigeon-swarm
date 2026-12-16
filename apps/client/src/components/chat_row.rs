// SPDX-License-Identifier: AGPL-3.0-only
//! A chat row of the side column: the avatar and the name of a contact.
//!
//! The whole row is the submit button of a form of its own, so a press sends
//! no field. The contact it stands for is held by the closure of the screen,
//! never by the page: no attribute names an account. The fill of the avatar
//! comes from three bytes of the account but names none: one of 1080
//! colours, shared by many accounts, and no press sends it back.

use dioxus::prelude::*;

use super::avatar::{Avatar, AvatarSize, initial_of};
use super::untrusted::Untrusted;
use super::user_colour::UserColour;
use crate::text::UserText;

/// A chat row. `form` is the id of its form; `name` is the name of the
/// contact as text the client did not write; `marker` is the id of the
/// not-built marker that describes the row, when there is one; `colour` is
/// the colour of the contact, which fills the avatar.
#[component]
pub fn ChatRow(
    form: String,
    name: UserText,
    open: bool,
    onsubmit: EventHandler<()>,
    #[props(default)] marker: Option<&'static str>,
    #[props(default)] colour: Option<UserColour>,
) -> Element {
    let state = if open { " open" } else { "" };
    let unavailable = marker.map(|_| "true");
    rsx! {
        form {
            id: form,
            class: "action-form",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                onsubmit.call(());
            },
            button {
                r#type: "submit",
                class: "chat-row{state}",
                "aria-disabled": unavailable,
                "aria-describedby": marker,
                Avatar { initial: initial_of(&name), size: AvatarSize::Px40, colour }
                span { class: "chat-row-name",
                    Untrusted { text: name }
                }
            }
        }
    }
}
