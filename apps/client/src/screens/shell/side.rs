// SPDX-License-Identifier: AGPL-3.0-only
//! The side column: the direct messages, one row per contact, and the user bar.

use dioxus::prelude::*;

use super::handlers::{ShellControl, row_form};
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::user_bar::{LinkTone, UserBar};
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::{self as text, PREVIEWS, SETTINGS};
use crate::model::shell::{Contacts, Link};
use crate::port::chat::{AccountKey, LinkState, Me};
use crate::screens::shell::bridge::Unbuilt;

/// The id of the marker of the settings button.
const SETTINGS_MARKER: &str = "shell-user-settings-marker";

/// The tone of the status dot for `link`.
const fn tone(link: Link) -> LinkTone {
    match link {
        Link::Opening => LinkTone::Waiting,
        Link::Open(LinkState::Connected) => LinkTone::Up,
        Link::Open(LinkState::Unreachable | LinkState::DeviceRemoved | LinkState::Closed)
        | Link::OpenFailed(_) => LinkTone::Down,
    }
}

/// The own name the user bar shows: the display name, else the username.
pub(super) fn own_name(me: Option<&Me>) -> String {
    me.and_then(|me| {
        me.name
            .as_ref()
            .map(|name| name.text().to_owned())
            .or_else(|| me.username.clone())
    })
    .unwrap_or_else(|| text::NO_OWN_NAME.to_owned())
}

/// The side column. `open` is the contact the main pane shows.
#[component]
pub fn Side(contacts: Contacts, me: Option<Me>, link: Link, open: Option<AccountKey>) -> Element {
    let desk = use_context::<Desk>();
    let rows = contacts.rows.clone();
    rsx! {
        aside { class: "side",
            div { class: "side-head",
                h2 { class: "side-title", "{text::DIRECT_MESSAGES}" }
                // "New message" opens the add flow: a chat starts with a contact.
                button {
                    r#type: "submit",
                    class: "icon-button",
                    form: ShellControl::NewMessage.form(),
                    "aria-label": text::NEW_MESSAGE,
                    Icon { name: IconName::Plus, size: IconSize::Px24 }
                }
                Fixed { control: ShellControl::NewMessage }
            }
            div { class: "side-list",
                if rows.is_empty() {
                    p { class: "side-empty", "{text::NO_CHATS}" }
                } else {
                    // Not built yet: the last message and time of each row.
                    Unbuilt { part: PREVIEWS }
                    // A row opens the conversation with its contact.
                    for (place, row) in rows.into_iter().enumerate() {
                        ChatRow {
                            key: "{place}",
                            form: row_form(place),
                            name: row.name.text().to_owned(),
                            open: open == Some(row.account),
                            colour: UserColour::of(row.account.bytes()),
                            onsubmit: move |()| desk.press(ShellControl::OpenChat(row.account)),
                        }
                    }
                }
                if contacts.loading && contacts.more.is_some() {
                    p { class: "side-more", "{text::LOADING_MORE_CONTACTS}" }
                } else if contacts.more.is_some() {
                    div { class: "side-more",
                        Button {
                            kind: ButtonKind::Link,
                            label: text::SHOW_MORE_CONTACTS,
                            form: ShellControl::MoreContacts.form(),
                        }
                        Fixed { control: ShellControl::MoreContacts }
                    }
                }
                if contacts.unreadable > 0 {
                    p { class: "side-unreadable", "{text::unreadable(contacts.unreadable)}" }
                    // Not built yet: reset an unreadable contact.
                    Unbuilt { part: text::UNREADABLE_RESET }
                }
                if contacts.fault.is_some() {
                    p { class: "side-fault", role: "note", "{text::CONTACTS_FAULT}" }
                }
            }
            div { class: "side-me",
                // Not built yet: the user settings.
                Unbuilt { part: SETTINGS, anchor: SETTINGS_MARKER }
                UserBar {
                    name: own_name(me.as_ref()),
                    status: text::status(link),
                    tone: tone(link),
                    settings_form: ShellControl::UserSettings.form().unwrap_or_default(),
                    settings_label: text::USER_SETTINGS,
                    settings_marker: SETTINGS_MARKER,
                    colour: me.as_ref().map(|me| UserColour::of(me.account.bytes())),
                }
                Fixed { control: ShellControl::UserSettings }
            }
        }
    }
}
