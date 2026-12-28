// SPDX-License-Identifier: AGPL-3.0-only
//! A chat row of the side column: the avatar and the name of a contact and,
//! when the chat has a message, the state, the start and the time of the
//! newest, and how many are new.
//!
//! The whole row is the submit button of a form of its own, so a press sends
//! no field. The contact it stands for is held by the closure of the screen,
//! never by the page: no attribute names an account. The fill of the avatar
//! comes from three bytes of the account but names none: one of 1080
//! colours, shared by many accounts, and no press sends it back.

use dioxus::prelude::*;

use super::avatar::{Avatar, AvatarSize, initial_of};
use super::icon::{Icon, IconName, IconSize};
use super::untrusted::Untrusted;
use super::user_colour::UserColour;
use crate::text::{Message, UserText};

/// How loud the state of a message is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowTone {
    /// Only the icon; the words stay for a screen reader.
    IconOnly,
    /// Nothing to do.
    Quiet,
    /// The message may be missing somewhere.
    Warn,
    /// The message did not go.
    Danger,
}

/// What the client says in the last line of a row: where an own newest message
/// is, or what is wrong with the chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowState {
    /// The icon, which only repeats the words.
    pub icon: IconName,
    /// The words.
    pub words: Message,
    /// What else is wrong with the chat, after the words.
    pub also: Option<Message>,
    /// How loud all of it is.
    pub tone: RowTone,
}

/// When the newest message was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowTime {
    /// What the row draws.
    pub shown: Message,
    /// The words a screen reader says in its place, for a short form that
    /// reads like another word.
    pub spoken: Option<Message>,
}

/// The newest message of a chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowLast {
    /// Where it is, for an own one.
    pub state: Option<RowState>,
    /// The start of its text, which the client did not write.
    pub preview: UserText,
    /// The text is longer than `preview`.
    pub cut: bool,
    /// When it was stored.
    pub time: RowTime,
}

/// The new messages of a chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowNew {
    /// The number the row draws. Assistive technology does not see it.
    pub shown: String,
    /// The words a screen reader says in its place, after the name.
    pub spoken: Message,
}

/// The words of the client that tell the account of a row from another one with
/// a name like it.
#[derive(Debug, Clone, PartialEq)]
pub struct RowMark {
    /// What a screen reader says before the name.
    pub said: Element,
    /// What is drawn on a line of its own under the name, never after it.
    pub line: Element,
}

/// A chat row. `form` is the id of its form; `name` is the name of the contact
/// as text the client did not write; `marker` is the id of the not-built marker
/// that describes the row, when there is one; `colour` is the colour of the
/// contact, which fills the avatar; `last` is the newest message, for a chat
/// that has one, and `new` its new messages, when there are any, with or
/// without `last`. `alert` is what the client says of the chat in the place of
/// the message and its time; the new messages stay. The words read in the order
/// name, new messages, state, message, time. `mark` stands with the name while
/// another account can be shown by a name like it. `sign` is a chip of the
/// client at the name, on a line of its own.
#[component]
pub fn ChatRow(
    form: String,
    name: UserText,
    open: bool,
    onsubmit: EventHandler<()>,
    #[props(default)] marker: Option<&'static str>,
    #[props(default)] colour: Option<UserColour>,
    #[props(default)] last: Option<RowLast>,
    #[props(default)] new: Option<RowNew>,
    #[props(default)] alert: Option<RowState>,
    #[props(default)] mark: Option<RowMark>,
    #[props(default)] sign: Option<Element>,
) -> Element {
    let state = if open { " open" } else { "" };
    let fresh = if new.is_some() { " new" } else { "" };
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
                class: "chat-row{state}{fresh}",
                "aria-disabled": unavailable,
                "aria-describedby": marker,
                Avatar { initial: initial_of(&name), size: AvatarSize::Px40, colour }
                if let Some(last) = last.filter(|_| alert.is_none()) {
                    Words { name, mark, sign, last, new }
                } else if alert.is_some() || new.is_some() {
                    ShortWords { name, mark, sign, state: alert, new }
                } else if mark.is_some() || sign.is_some() {
                    span { class: "chat-row-words",
                        Name { name, mark, sign }
                    }
                } else {
                    span { class: "chat-row-name",
                        Untrusted { text: name }
                    }
                }
            }
        }
    }
}

/// The name, with its mark and its chip when it has them.
#[component]
fn Name(name: UserText, mark: Option<RowMark>, sign: Option<Element>) -> Element {
    let (said, line) = mark.map(|mark| (mark.said, mark.line)).unzip();
    rsx! {
        if let Some(said) = said {
            {said}
        }
        span { class: "chat-row-name",
            Untrusted { text: name }
        }
        if let Some(line) = line {
            {line}
        }
        if let Some(sign) = sign {
            span { class: "name-sign", {sign} }
        }
    }
}

/// The name over the newest message, and its time over the number of new ones.
#[component]
fn Words(
    name: UserText,
    mark: Option<RowMark>,
    sign: Option<Element>,
    last: RowLast,
    new: Option<RowNew>,
) -> Element {
    rsx! {
        span { class: "chat-row-words",
            Name { name, mark, sign }
            if let Some(new) = new.clone() {
                NewSpoken { spoken: new.spoken }
            }
            span { class: "chat-row-last",
                if let Some(state) = last.state {
                    State { state }
                }
                span { class: "chat-row-preview",
                    Untrusted { text: last.preview }
                    if last.cut {
                        "…"
                    }
                }
            }
        }
        span { class: "chat-row-end",
            span { class: "chat-row-time",
                if let Some(spoken) = &last.time.spoken {
                    span { "aria-hidden": "true", "{last.time.shown}" }
                    span { class: "for-assistive", "{spoken}" }
                } else {
                    "{last.time.shown}"
                }
            }
            if let Some(new) = new {
                NewShown { shown: new.shown }
            }
        }
    }
}

/// The name over what the client says of the chat, if it says something, and the
/// number of new messages: a row that shows no message.
#[component]
fn ShortWords(
    name: UserText,
    mark: Option<RowMark>,
    sign: Option<Element>,
    state: Option<RowState>,
    new: Option<RowNew>,
) -> Element {
    rsx! {
        span { class: "chat-row-words",
            Name { name, mark, sign }
            if let Some(new) = new.clone() {
                NewSpoken { spoken: new.spoken }
            }
            if let Some(state) = state {
                span { class: "chat-row-last",
                    State { state }
                }
            }
        }
        if let Some(new) = new {
            span { class: "chat-row-end",
                NewShown { shown: new.shown }
            }
        }
    }
}

/// How many messages are new, for assistive technology.
#[component]
fn NewSpoken(spoken: Message) -> Element {
    rsx! {
        span { class: "for-assistive", "{spoken}" }
    }
}

/// The number of new messages as it is drawn.
#[component]
fn NewShown(shown: String) -> Element {
    rsx! {
        span { class: "chat-row-new", "aria-hidden": "true", "{shown}" }
    }
}

/// The icon and the words of a [`RowState`].
#[component]
fn State(state: RowState) -> Element {
    let class = match state.tone {
        RowTone::IconOnly | RowTone::Quiet => "chat-row-state",
        RowTone::Warn => "chat-row-state warn",
        RowTone::Danger => "chat-row-state failed",
    };
    let words = if state.tone == RowTone::IconOnly {
        "for-assistive"
    } else {
        "chat-row-state-words"
    };
    rsx! {
        span { class,
            Icon { name: state.icon, size: IconSize::Px13 }
            span { class: words,
                "{state.words}"
                if let Some(also) = state.also {
                    " · {also}"
                }
            }
        }
    }
}
