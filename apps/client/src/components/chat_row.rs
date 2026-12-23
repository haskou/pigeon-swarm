// SPDX-License-Identifier: AGPL-3.0-only
//! A chat row of the side column: the avatar and the name of a contact and,
//! when the chat has a message, the state, the start and the time of the
//! newest.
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

/// Where the newest message is, for an own one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowState {
    /// The icon, which only repeats the words.
    pub icon: IconName,
    /// The words.
    pub words: Message,
    /// How loud both are.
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

/// A chat row. `form` is the id of its form; `name` is the name of the
/// contact as text the client did not write; `marker` is the id of the
/// not-built marker that describes the row, when there is one; `colour` is
/// the colour of the contact, which fills the avatar; `last` is the newest
/// message, for a chat that has one. The words read in the order name, state,
/// message, time.
#[component]
pub fn ChatRow(
    form: String,
    name: UserText,
    open: bool,
    onsubmit: EventHandler<()>,
    #[props(default)] marker: Option<&'static str>,
    #[props(default)] colour: Option<UserColour>,
    #[props(default)] last: Option<RowLast>,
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
                if let Some(last) = last {
                    Words { name, last }
                } else {
                    span { class: "chat-row-name",
                        Untrusted { text: name }
                    }
                }
            }
        }
    }
}

/// The name over the newest message, and its time.
#[component]
fn Words(name: UserText, last: RowLast) -> Element {
    rsx! {
        span { class: "chat-row-words",
            span { class: "chat-row-name",
                Untrusted { text: name }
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
        span { class: "chat-row-time",
            if let Some(spoken) = &last.time.spoken {
                span { "aria-hidden": "true", "{last.time.shown}" }
                span { class: "for-assistive", "{spoken}" }
            } else {
                "{last.time.shown}"
            }
        }
    }
}

/// The icon and the words of the state of an own message.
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
            span { class: words, "{state.words}" }
        }
    }
}
