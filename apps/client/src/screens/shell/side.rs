// SPDX-License-Identifier: AGPL-3.0-only
//! The side column: the direct messages, one row per chat and then one per
//! contact with no message, and the user bar.

use std::time::SystemTime;

use dioxus::prelude::*;

use pigeon_platform::utc_offset::LocalOffset;

use super::conversation::offset_at;
use super::delivery::icon_of;
use super::handlers::{ShellControl, row_form};
use super::news::row_new;
use super::parts::{MarkLine, NotOfficialChip, SpokenMark};
use super::{Desk, Fixed, OffsetHandle};
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::{ChatRow, RowLast, RowMark, RowState, RowTime, RowTone};
use crate::components::dialog::use_return;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::marker::Unbuilt;
use crate::components::texts::texts;
use crate::components::user_bar::{LinkTone, MenuRow, UserBar};
use crate::components::user_colour::UserColour;
use crate::model::shell::official::is_marked;
use crate::model::shell::strings::chat::{Loudness, short_words};
use crate::model::shell::strings::{UNREADABLE_RESET, status, unreadable};
use crate::model::shell::time::{RowDay, clock, day_line, day_number, row_day};
use crate::model::shell::{Column, ColumnRow, Link, ShortNumber};
use crate::port::chat::{AccountKey, ContactLine, Delivery, LastMessage, LinkState, Me};
use crate::text::shell::{chat as chat_keys, side as key, time as time_keys};
use crate::text::{Message, Texts, UserText};

/// The tone of the status dot for `link`.
const fn tone(link: Link) -> LinkTone {
    match link {
        Link::Opening | Link::Open(LinkState::Partly) => LinkTone::Waiting,
        Link::Open(LinkState::Connected) => LinkTone::Up,
        Link::Open(LinkState::Unreachable | LinkState::DeviceRemoved | LinkState::Closed)
        | Link::OpenFailed(_) => LinkTone::Down,
    }
}

/// The own name the user bar shows: the display name, else the username,
/// else the word "You" of the language. No name while the person was not read:
/// one with a name is never called "You".
pub(crate) fn own_name(me: Option<&Me>) -> UserText {
    me.map_or_else(|| UserText::new(String::new()), |_| name_or_you(me))
}

/// The name over the own messages: the one of [`own_name`], and the word "You"
/// also while the person was not read, which says there whose the message is.
pub(crate) fn name_or_you(me: Option<&Me>) -> UserText {
    me.and_then(|me| {
        me.name
            .as_ref()
            .map(|name| name.text().to_owned())
            .or_else(|| me.username.as_ref().map(|held| held.name.clone()))
    })
    .map_or_else(
        || UserText::from(texts().plain(key::NO_OWN_NAME)),
        UserText::new,
    )
}

/// When the message of `time_ms` came, as a row draws it on the local day
/// `today`.
fn time_of(time_ms: u64, words: &Texts, offsets: &dyn LocalOffset, today: Option<u64>) -> RowTime {
    let offset = offset_at(offsets, time_ms);
    let (shown, short) = match row_day(time_ms, offset, today) {
        RowDay::Today => (
            words.words(time_keys::CLOCK, &clock(time_ms, offset)),
            false,
        ),
        RowDay::Yesterday => (words.plain(time_keys::YESTERDAY), false),
        RowDay::Weekday(day) => (words.words(time_keys::WEEKDAY_SHORT, &day), true),
        RowDay::Date(day) => (words.words(time_keys::DATE_SHORT, &day), true),
        RowDay::DateWithYear(day) => (words.words(time_keys::DATE_YEAR_SHORT, &day), true),
    };
    RowTime {
        shown,
        spoken: short.then(|| words.words(time_keys::DAY, &day_line(time_ms, offset))),
    }
}

/// The state `state` of an own newest message as its row draws it.
fn state_of(state: Delivery, words: &Texts) -> RowState {
    let (key, loudness) = short_words(state);
    RowState {
        icon: icon_of(state, loudness),
        words: words.plain(key),
        also: None,
        tone: match loudness {
            Loudness::Quiet if state == Delivery::Sent => RowTone::IconOnly,
            Loudness::Quiet => RowTone::Quiet,
            Loudness::Warn => RowTone::Warn,
            Loudness::Danger => RowTone::Danger,
        },
    }
}

/// The newest message `last` of a chat as its row draws it on the local day
/// `today`. A line break in the text is a space: the row has one line for it.
fn last_of(
    last: &LastMessage,
    words: &Texts,
    offsets: &dyn LocalOffset,
    today: Option<u64>,
) -> RowLast {
    RowLast {
        state: last.delivery.map(|state| state_of(state, words)),
        preview: UserText::new(last.preview.as_text().replace(['\r', '\n'], " ")),
        cut: last.cut,
        time: time_of(last.time_ms, words, offsets, today),
    }
}

/// An alert of the client over a chat. Its icon and its colour are the
/// client's: no message can draw them.
fn alert(words: Message, tone: RowTone) -> RowState {
    RowState {
        icon: IconName::Alert,
        words,
        also: None,
        tone,
    }
}

/// What the row `row` says in the place of its newest message, and `None` when
/// nothing is wrong with the chat. This is the one place that joins the alerts:
///
/// - an own message of the chat was not sent. That stands in the place of the
///   state of the newest one;
/// - a received one found no room, and the chat was not opened since. The alert
///   takes the place of the newest message, so when that is an own one that is
///   not known to be sent, its state stands first.
fn alert_of(row: &ColumnRow, words: &Texts) -> Option<RowState> {
    if !row.unsaved {
        return row
            .unsent
            .then(|| alert(words.plain(chat_keys::UNSENT_SHORT), RowTone::Danger));
    }
    let own = if row.unsent {
        Some(alert(
            words.plain(chat_keys::UNSENT_BESIDE),
            RowTone::Danger,
        ))
    } else {
        not_sent_state(row, words)
    };
    let Some(own) = own else {
        return Some(alert(words.plain(chat_keys::NOT_SAVED), RowTone::Warn));
    };
    let tone = match own.tone {
        RowTone::Danger => RowTone::Danger,
        RowTone::IconOnly | RowTone::Quiet | RowTone::Warn => RowTone::Warn,
    };
    Some(RowState {
        also: Some(words.plain(chat_keys::OTHER_NOT_SAVED)),
        ..alert(own.words, tone)
    })
}

/// The state of the newest message of `row`, when it is an own one in any state
/// but sent.
fn not_sent_state(row: &ColumnRow, words: &Texts) -> Option<RowState> {
    row.last
        .as_ref()
        .and_then(|last| last.delivery)
        .filter(|state| *state != Delivery::Sent)
        .map(|state| state_of(state, words))
}

/// The newest message and the alert of the row `row` on the local day `today`,
/// never both. Without `previews` no text and no time of a message is read: only
/// the state of an own one that is not sent is left.
pub(crate) fn last_line(
    row: &ColumnRow,
    words: &Texts,
    offsets: &dyn LocalOffset,
    today: Option<u64>,
    previews: bool,
) -> (Option<RowLast>, Option<RowState>) {
    if let Some(alert) = alert_of(row, words) {
        return (None, Some(alert));
    }
    if !previews {
        return (None, not_sent_state(row, words));
    }
    let last = row.last.as_ref();
    let last = last.map(|last| last_of(last, words, offsets, today));
    (last, None)
}

/// The mark `mark` as a row draws it and says it.
pub(crate) fn mark_of(mark: ShortNumber) -> RowMark {
    RowMark {
        said: rsx! {
            SpokenMark { mark: mark.clone() }
        },
        line: rsx! {
            MarkLine { mark }
        },
    }
}

/// The chip of the row of `contact`, when "Not official" stands at its name.
pub(crate) fn sign_of(contact: &ContactLine) -> Option<Element> {
    is_marked(Some(contact.trust), &contact.name).then(|| {
        rsx! {
            NotOfficialChip {}
        }
    })
}

/// The local day of `now`, counted as [`day_number`] counts; `None` for a
/// clock set before 1970.
pub(crate) fn day_of(offsets: &dyn LocalOffset, now: SystemTime) -> Option<u64> {
    let since = now.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    let now_ms = u64::try_from(since.as_millis()).ok()?;
    Some(day_number(now_ms, offset_at(offsets, now_ms)))
}

/// The side column. `open` is the contact the main pane shows; `entry` is the
/// row of the message requests, over the chats. `today` is the local day of now
/// ([`day_of`]), which the caller reads at each redraw: this component is drawn
/// again only when what it is given changes. Without `previews` no row shows a
/// message or its time.
#[component]
pub fn Side(
    column: Column,
    me: Option<Me>,
    link: Link,
    open: Option<AccountKey>,
    today: Option<u64>,
    previews: bool,
    entry: Element,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let new_message = use_return(ShellControl::NewMessage.form());
    let offsets = use_context::<OffsetHandle>().0;
    let none = column.has_no_chat();
    let rows: Vec<_> = column
        .rows
        .into_iter()
        .map(|row| {
            let (last, alert) = last_line(&row, &words, &*offsets, today, previews);
            let mark = row.mark.map(mark_of);
            (row.contact, mark, last, row_new(row.unread, &words), alert)
        })
        .collect();
    rsx! {
        aside { class: "side",
            {entry}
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
                    // Chats that were not read, or could not be, are not known to be none.
                    if none {
                        p { class: "side-empty", "{words.plain(key::NO_CHATS)}" }
                    }
                } else {
                    // A row opens the conversation with its contact.
                    for (place, (row, mark, last, new, alert)) in rows.into_iter().enumerate() {
                        ChatRow {
                            key: "{place}",
                            form: row_form(place),
                            name: UserText::new(row.name.text().to_owned()),
                            open: open == Some(row.account),
                            colour: UserColour::of(row.account.bytes()),
                            last,
                            new,
                            alert,
                            mark,
                            sign: sign_of(&row),
                            onsubmit: move |()| desk.press(ShellControl::OpenChat(row.account)),
                        }
                    }
                }
                if column.loading {
                    p { class: "side-more", "{words.plain(key::LOADING_MORE_CONTACTS)}" }
                } else if column.more {
                    div { class: "side-more",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(key::SHOW_MORE_CONTACTS),
                            form: ShellControl::MoreContacts.form(),
                        }
                        Fixed { control: ShellControl::MoreContacts }
                    }
                }
                if column.unreadable_chats > 0 {
                    p { class: "side-unreadable", "{words.words(key::UNREADABLE_CHATS, &unreadable(column.unreadable_chats))}" }
                }
                if column.unreadable > 0 {
                    p { class: "side-unreadable", "{words.words(key::UNREADABLE, &unreadable(column.unreadable))}" }
                    // Not built yet: reset an unreadable contact.
                    Unbuilt { part: UNREADABLE_RESET }
                }
                if column.chats_fault.is_some() {
                    p { class: "side-fault", role: "note", "{words.plain(key::CHATS_FAULT)}" }
                }
                if column.contacts_fault.is_some() {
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
            }
        }
    }
}
