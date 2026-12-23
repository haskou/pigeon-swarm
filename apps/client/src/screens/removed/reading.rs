// SPDX-License-Identifier: AGPL-3.0-only
//! The stored chats of a removed device, for reading only: the line about the
//! removal over every page, the contacts, and the messages of the open chat.
//!
//! The rows, the head and the messages are those of the shell. In the place of
//! the composer a line says that nothing can be sent: it is text, not a field
//! that is off. Text of a person is drawn by the parts of the shell only.

use dioxus::prelude::*;
use pigeon_platform::utc_offset::LocalOffset;

use super::{Fixed, Reader, RemovedControl};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::logo::Logo;
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::removed::{Pane, Removed};
use crate::model::shell::strings::chat::history_fault;
use crate::model::shell::strings::{PREVIEWS, unreadable};
use crate::model::shell::{Contacts, Conversation};
use crate::port::chat::{AccountKey, ContactLine, Me, StoredRequests};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::screens::notices::NoticeControl;
use crate::screens::shell::conversation::{ChatHead, Messages, Shown, shown_of};
use crate::screens::shell::handlers::row_form;
use crate::screens::shell::side::{name_or_you, own_name};
use crate::screens::shell::stream::ChatStream;
use crate::text::UserText;
use crate::text::common::words as common;
use crate::text::history::erase;
use crate::text::notices::seed;
use crate::text::removed::reading as key;
use crate::text::shell::{chat as chat_key, side};

/// The page. `offsets` gives the local time of a stored message.
pub(super) fn reading_view(state: &Removed, offsets: &dyn LocalOffset) -> Element {
    let me = name_or_you(state.me.as_ref());
    let own = state
        .me
        .as_ref()
        .map(|me| UserColour::of(me.account.bytes()));
    let open = state.chat.as_ref().map(|chat| chat.with);
    let pane = match state.pane() {
        Pane::Empty => rsx! {},
        Pane::NoChats => rsx! { NoChats {} },
        Pane::Pick => rsx! { PickChat {} },
        Pane::Chat(chat, row) => rsx! {
            StoredChat {
                shown: shown_of(&state.drawn(), offsets, &[], &[], chat),
                chat: chat.clone(),
                row: row.clone(),
                me,
                own,
            }
        },
    };
    rsx! {
        RemovedBar {}
        div { class: "shell-body",
            div { class: "shell-columns",
                // The mark of the app. It is no way anywhere: there is one page.
                div { class: "rail",
                    div { class: "rail-home selected rail-mark", Logo {} }
                }
                ReadSide {
                    contacts: state.contacts.clone(),
                    me: state.me.clone(),
                    requests: state.requests,
                    open,
                }
                main { class: "shell-main flush", {pane} }
            }
        }
    }
}

/// The line about the removal, over every page. It cannot be closed.
#[component]
fn RemovedBar() -> Element {
    let words = texts();
    rsx! {
        div { class: "removed-bar-area",
            section { class: "removed-bar", "aria-label": words.plain(key::BAR),
                Icon { name: IconName::Device, size: IconSize::Px17 }
                div { class: "removed-bar-words",
                    p { class: "removed-bar-title", "{words.plain(key::BAR)}" }
                    p { class: "removed-bar-text", "{words.plain(seed::LINE)}" }
                    ActionButton {
                        form: NoticeControl::Guide.form(),
                        kind: ButtonKind::Link,
                        label: words.plain(seed::HELP_LINK),
                        small: true,
                    }
                }
                Button {
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::BACK),
                    form: RemovedControl::Back.form(),
                    icon: IconName::Back,
                    small: true,
                }
                Fixed { control: RemovedControl::Back }
            }
        }
    }
}

/// The side column: the contacts with a chat, whether message requests are
/// stored, and the person with the lock. `open` is the contact of the open
/// chat.
#[component]
fn ReadSide(
    contacts: Contacts,
    me: Option<Me>,
    requests: StoredRequests,
    open: Option<AccountKey>,
) -> Element {
    let reader = use_context::<Reader>();
    let words = texts();
    let name = own_name(me.as_ref());
    let colour = me.as_ref().map(|me| UserColour::of(me.account.bytes()));
    let rows = contacts.rows.clone();
    rsx! {
        aside { class: "side",
            div { class: "side-head read-head",
                h2 { class: "side-title", "{words.plain(side::DIRECT_MESSAGES)}" }
            }
            div { class: "side-list",
                if !rows.is_empty() {
                    // Not built yet: the last message and time of each row.
                    Unbuilt { part: PREVIEWS }
                }
                for (place, row) in rows.into_iter().enumerate() {
                    ChatRow {
                        key: "{place}",
                        form: row_form(place),
                        name: UserText::new(row.name.text().to_owned()),
                        open: open == Some(row.account),
                        colour: UserColour::of(row.account.bytes()),
                        onsubmit: move |()| reader.press(RemovedControl::Chat(row.account)),
                    }
                }
                if contacts.loading && contacts.more.is_some() {
                    p { class: "side-more", "{words.plain(side::LOADING_MORE_CONTACTS)}" }
                } else if contacts.more.is_some() {
                    div { class: "side-more",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(side::SHOW_MORE_CONTACTS),
                            form: RemovedControl::More.form(),
                        }
                        Fixed { control: RemovedControl::More }
                    }
                }
                if contacts.unreadable > 0 {
                    p { class: "side-unreadable", "{words.words(side::UNREADABLE, &unreadable(contacts.unreadable))}" }
                }
                if contacts.fault.is_some() {
                    p { class: "side-fault", role: "note", "{words.plain(side::CONTACTS_FAULT)}" }
                }
            }
            div { class: "side-me read-foot",
                if requests == StoredRequests::Perhaps {
                    p { class: "read-requests", role: "note", "{words.plain(key::REQUESTS)}" }
                }
                div { class: "read-me",
                    div { class: "read-me-person",
                        Avatar { initial: initial_of(&name), size: AvatarSize::Px32, colour }
                        div { class: "user-bar-who",
                            p { class: "user-bar-name",
                                Untrusted { text: name }
                            }
                            p { class: "user-bar-status reading", "{words.plain(key::STATUS)}" }
                        }
                    }
                    Button {
                        kind: ButtonKind::Neutral,
                        label: words.plain(side::USER_MENU_LOCK),
                        form: RemovedControl::Lock.form(),
                        wide: true,
                        icon: IconName::Lock,
                        small: true,
                    }
                    Fixed { control: RemovedControl::Lock }
                }
            }
        }
    }
}

/// The pane while no chat is open.
#[component]
fn PickChat() -> Element {
    rsx! {
        div { class: "read-pane",
            h2 { class: "read-title read-pick", "{texts().plain(key::PICK)}" }
        }
    }
}

/// The pane of a device that stores no chat. Its heading takes the focus: there
/// is no row to go to.
#[component]
fn NoChats() -> Element {
    let words = texts();
    rsx! {
        div { class: "read-pane",
            h2 { class: "read-title", tabindex: "-1", autofocus: true, "{words.plain(key::NONE_TITLE)}" }
            p { class: "read-text", "{words.plain(key::NONE_TEXT)}" }
        }
    }
}

/// The chat `chat` with the contact `row`: its messages `shown`, between the
/// person `me` of the colour `own` and the contact.
#[component]
fn StoredChat(
    chat: Conversation,
    row: ContactLine,
    shown: Vec<Shown>,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
) -> Element {
    let words = texts();
    let reader = use_context::<Reader>();
    let onmore = use_callback(move |message| reader.press(RemovedControl::MoreText(message)));
    let name = UserText::new(row.name.text().to_owned());
    let colour = UserColour::of(row.account.bytes());
    let empty = shown.is_empty() && chat.is_known();
    rsx! {
        section { class: "conversation",
            ChatHead { row }
            ChatStream { chat: chat.clone(),
                if chat.is_reading() {
                    p { class: "chat-older", "{words.plain(chat_key::LOADING)}" }
                } else if chat.loading_older {
                    p { class: "chat-older", "{words.plain(chat_key::LOADING_OLDER)}" }
                } else if chat.older().is_some() {
                    div { class: "chat-older",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(chat_key::SHOW_OLDER),
                            form: RemovedControl::Older.form(),
                        }
                        Fixed { control: RemovedControl::Older }
                    }
                }
                if let Some(fault) = chat.fault {
                    NoticeBox { notice: history_fault(fault) }
                }
                if empty {
                    p { class: "chat-empty", "{words.plain(erase::EMPTY)}" }
                }
                Messages { shown, me, own, name, colour, retry: false, app_retries: false, sends: false, onmore }
            }
            div { class: "composer-area",
                div { class: "read-end", role: "note",
                    Icon { name: IconName::Lock, size: IconSize::Px17 }
                    div { class: "read-end-words",
                        p { class: "read-end-title", "{words.plain(chat_key::SEND_DEVICE_REMOVED_TITLE)}" }
                        p { class: "read-end-text", "{words.plain(chat_key::SEND_DEVICE_REMOVED_TEXT)}" }
                    }
                }
            }
        }
    }
}
