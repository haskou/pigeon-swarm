// SPDX-License-Identifier: AGPL-3.0-only
//! The side column: the direct messages, one row per contact, and the user bar.

use dioxus::prelude::*;

use super::handlers::{ShellControl, row_form};
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::dialog::use_return;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::components::user_bar::{LinkTone, MenuRow, UserBar};
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::{PREVIEWS, UNREADABLE_RESET, status, unreadable};
use crate::model::shell::{Contacts, Link};
use crate::port::chat::{AccountKey, LinkState, Me};
use crate::screens::first_run::Unbuilt;
use crate::text::UserText;
use crate::text::shell::side as key;

/// The tone of the status dot for `link`.
const fn tone(link: Link) -> LinkTone {
    match link {
        Link::Opening => LinkTone::Waiting,
        Link::Open(LinkState::Connected) => LinkTone::Up,
        Link::Open(LinkState::Unreachable | LinkState::DeviceRemoved | LinkState::Closed)
        | Link::OpenFailed(_) => LinkTone::Down,
    }
}

/// The own name the user bar shows: the display name, else the username,
/// else the word "You" of the language.
pub(super) fn own_name(me: Option<&Me>) -> UserText {
    me.and_then(|me| {
        me.name
            .as_ref()
            .map(|name| name.text().to_owned())
            .or_else(|| me.username.clone())
    })
    .map_or_else(
        || UserText::from(texts().plain(key::NO_OWN_NAME)),
        UserText::new,
    )
}

/// The side column. `open` is the contact the main pane shows.
#[component]
pub fn Side(contacts: Contacts, me: Option<Me>, link: Link, open: Option<AccountKey>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let new_message = use_return(ShellControl::NewMessage.form());
    let rows = contacts.rows.clone();
    rsx! {
        aside { class: "side",
            div { class: "side-head",
                h2 { class: "side-title", "{words.plain(key::DIRECT_MESSAGES)}" }
                // "New message" opens the add flow: a chat starts with a contact.
                for epoch in [new_message.key] {
                    button {
                        key: "{epoch}",
                        r#type: "submit",
                        class: "icon-button",
                        form: ShellControl::NewMessage.form(),
                        autofocus: new_message.autofocus,
                        "aria-label": words.plain(key::NEW_MESSAGE),
                        Icon { name: IconName::Plus, size: IconSize::Px24 }
                    }
                }
                Fixed { control: ShellControl::NewMessage }
            }
            div { class: "side-list",
                if rows.is_empty() {
                    p { class: "side-empty", "{words.plain(key::NO_CHATS)}" }
                } else {
                    // Not built yet: the last message and time of each row.
                    Unbuilt { part: PREVIEWS }
                    // A row opens the conversation with its contact.
                    for (place, row) in rows.into_iter().enumerate() {
                        ChatRow {
                            key: "{place}",
                            form: row_form(place),
                            name: UserText::new(row.name.text().to_owned()),
                            open: open == Some(row.account),
                            colour: UserColour::of(row.account.bytes()),
                            onsubmit: move |()| desk.press(ShellControl::OpenChat(row.account)),
                        }
                    }
                }
                if contacts.loading && contacts.more.is_some() {
                    p { class: "side-more", "{words.plain(key::LOADING_MORE_CONTACTS)}" }
                } else if contacts.more.is_some() {
                    div { class: "side-more",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(key::SHOW_MORE_CONTACTS),
                            form: ShellControl::MoreContacts.form(),
                        }
                        Fixed { control: ShellControl::MoreContacts }
                    }
                }
                if contacts.unreadable > 0 {
                    p { class: "side-unreadable", "{words.words(key::UNREADABLE, &unreadable(contacts.unreadable))}" }
                    // Not built yet: reset an unreadable contact.
                    Unbuilt { part: UNREADABLE_RESET }
                }
                if contacts.fault.is_some() {
                    p { class: "side-fault", role: "note", "{words.plain(key::CONTACTS_FAULT)}" }
                }
            }
            div { class: "side-me",
                UserBar {
                    name: own_name(me.as_ref()),
                    status: words.plain(status(link)),
                    tone: tone(link),
                    label: words.plain(key::USER_MENU_LABEL),
                    settings: MenuRow {
                        form: ShellControl::UserSettings.form().unwrap_or_default(),
                        icon: IconName::Sliders,
                        label: words.plain(key::USER_SETTINGS),
                    },
                    lock: MenuRow {
                        form: ShellControl::Lock.form().unwrap_or_default(),
                        icon: IconName::Lock,
                        label: words.plain(key::USER_MENU_LOCK),
                    },
                    colour: me.as_ref().map(|me| UserColour::of(me.account.bytes())),
                }
                Fixed { control: ShellControl::UserSettings }
                Fixed { control: ShellControl::Lock }
            }
        }
    }
}
