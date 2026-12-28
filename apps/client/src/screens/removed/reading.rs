// SPDX-License-Identifier: AGPL-3.0-only
//! The stored chats of a removed device, for reading only: the line about the
//! removal over every page, the chats, and the messages of the open one.
//!
//! The rows, the head and the messages are those of the shell. In the place of
//! the composer a line says that nothing can be sent: it is text, not a field
//! that is off. Text of a person is drawn by the parts of the shell only.

use std::time::SystemTime;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::LocalOffset;

use super::{Fixed, Reader, RemovedControl};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::logo::Logo;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::removed::{Pane, Removed};
use crate::model::shell::strings::chat::history_fault;
use crate::model::shell::strings::unreadable;
use crate::model::shell::{Column, Conversation, ShortNumber};
use crate::port::chat::{AccountKey, ContactLine, Me, StoredRequests};
use crate::port::senders::SenderPlace;
use crate::screens::notices::NoticeControl;
use crate::screens::shell::OffsetHandle;
use crate::screens::shell::conversation::{ChatHead, Messages, Shown, UnreadableUnsent, shown_of};
use crate::screens::shell::handlers::row_form;
use crate::screens::shell::side::{
    day_of, last_of, mark_of, name_or_you, not_sent, own_name, shown_or_hidden, sign_of,
};
use crate::screens::shell::stream::ChatStream;
use crate::text::UserText;
use crate::text::common::words as common;
use crate::text::history::erase;
use crate::text::notices::seed;
use crate::text::removed::reading as key;
use crate::text::shell::{chat as chat_key, side};

/// The page. `offsets` gives the local time of a stored message; without
/// `previews` no row of a chat shows its last one. `senders` says at which
/// messages of a group the open chat names the sender.
pub(super) fn reading_view(
    state: &Removed,
    offsets: &dyn LocalOffset,
    previews: bool,
    senders: SenderPlace,
) -> Element {
    let me = name_or_you(state.me.as_ref());
    let own = state
        .me
        .as_ref()
        .map(|me| UserColour::of(me.account.bytes()));
    let open = state.chat().map(Conversation::with);
    let pane = match state.pane() {
        Pane::Empty => rsx! {},
        Pane::NoChats => rsx! { NoChats {} },
        Pane::Pick => rsx! { PickChat {} },
        Pane::Chat(chat, row) => rsx! {
            StoredChat {
                shown: shown_of(&state.drawn(), offsets, &[], &state.left_unsent(), &[], chat),
                chat: chat.clone(),
                mark: state.names.mark(row),
                row: row.clone(),
                me,
                own,
                senders,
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
                    column: state.column(),
                    me: state.me.clone(),
                    requests: state.requests,
                    open,
                    today: day_of(offsets, SystemTime::now()),
                    previews,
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

/// The side column: the stored chats with their last message and its time, or
/// that a message was not sent, then the contacts with no message, whether
/// message requests are stored, and the person with the lock. `open` is the
/// contact of the open chat, and `today` the local day of now. Without
/// `previews` no row shows a message or its time.
#[component]
fn ReadSide(
    column: Column,
    me: Option<Me>,
    requests: StoredRequests,
    open: Option<AccountKey>,
    today: Option<u64>,
    previews: bool,
) -> Element {
    let reader = use_context::<Reader>();
    let words = texts();
    let name = own_name(me.as_ref());
    let colour = me.as_ref().map(|me| UserColour::of(me.account.bytes()));
    let offsets = use_context::<OffsetHandle>().0;
    let rows = column.rows.into_iter().map(|row| {
        let last = row
            .last
            .as_ref()
            .map(|last| last_of(last, &words, &*offsets, today));
        let alert = row.unsent.then(|| not_sent(&words));
        let (last, alert) = shown_or_hidden(last, alert, previews);
        (row.contact, row.mark.map(mark_of), last, alert)
    });
    rsx! {
        aside { class: "side",
            div { class: "side-head read-head",
                h2 { class: "side-title", "{words.plain(side::DIRECT_MESSAGES)}" }
            }
            div { class: "side-list",
                for (place, (row, mark, last, alert)) in rows.enumerate() {
                    ChatRow {
                        key: "{place}",
                        form: row_form(place),
                        name: UserText::new(row.name.text().to_owned()),
                        open: open == Some(row.account),
                        colour: UserColour::of(row.account.bytes()),
                        last,
                        mark,
                        sign: sign_of(&row),
                        alert,
                        onsubmit: move |()| reader.press(RemovedControl::Chat(row.account)),
                    }
                }
                if column.loading {
                    p { class: "side-more", "{words.plain(side::LOADING_MORE_CONTACTS)}" }
                } else if column.more {
                    div { class: "side-more",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(side::SHOW_MORE_CONTACTS),
                            form: RemovedControl::More.form(),
                        }
                        Fixed { control: RemovedControl::More }
                    }
                }
                if column.unreadable_chats > 0 {
                    p { class: "side-unreadable", "{words.words(side::UNREADABLE_CHATS, &unreadable(column.unreadable_chats))}" }
                }
                if column.unreadable > 0 {
                    p { class: "side-unreadable", "{words.words(side::UNREADABLE, &unreadable(column.unreadable))}" }
                }
                if column.chats_fault.is_some() {
                    p { class: "side-fault", role: "note", "{words.plain(side::CHATS_FAULT)}" }
                }
                if column.contacts_fault.is_some() {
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
/// person `me` of the colour `own` and the contact. `mark` stands under the name,
/// and `senders` says at which messages of a group the sender is named.
#[component]
fn StoredChat(
    chat: Conversation,
    row: ContactLine,
    mark: Option<ShortNumber>,
    shown: Vec<Shown>,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
    senders: SenderPlace,
) -> Element {
    let words = texts();
    let reader = use_context::<Reader>();
    let onmore = use_callback(move |message| reader.press(RemovedControl::MoreText(message)));
    let name = UserText::new(row.name.text().to_owned());
    let colour = UserColour::of(row.account.bytes());
    let unreadable_count = chat.unreadable_unsent();
    let empty = shown.is_empty() && unreadable_count == 0 && chat.is_known();
    rsx! {
        section { class: "conversation",
            ChatHead { row, mark }
            ChatStream { chat: chat.clone(),
                if chat.is_reading() {
                    p { class: "chat-older", "{words.plain(chat_key::LOADING)}" }
                } else if chat.reads_older() {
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
                if let Some(fault) = chat.fault() {
                    NoticeBox { notice: history_fault(fault) }
                }
                if empty {
                    p { class: "chat-empty", "{words.plain(erase::EMPTY)}" }
                }
                Messages { shown, senders, me, own, name, colour, retry: false, app_retries: false, sends: false, onmore }
                UnreadableUnsent { count: unreadable_count }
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
