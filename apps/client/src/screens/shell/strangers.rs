// SPDX-License-Identifier: AGPL-3.0-only
//! The card of the privacy page with the switch that refuses the first messages
//! of people the person has not added.
//!
//! The switch is a submit button with the role of one: the page listens for
//! nothing new. It shows only the value that the account library gave. Before
//! the first answer there is no switch; a value that cannot be read has two
//! buttons in its place, and the card says that messages may be dropped.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::{ShellControl, StrangersPress};
use crate::components::button::{Button, ButtonKind};
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::model::shell::{Setting, Strangers};
use crate::text::requests::setting::{self, self as text};

/// The id of the title of the setting: the name of the switch.
const TITLE_ID: &str = "strangers-title";

/// The id of what the setting does: the description of the switch.
const TEXT_ID: &str = "strangers-text";

/// The card, with the setting `strangers`.
#[component]
pub fn StrangersCard(strangers: Strangers) -> Element {
    let words = texts();
    let busy = strangers.busy();
    rsx! {
        p { class: "settings-card-text", "{words.plain(text::INTRO)}" }
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(text::CARD)}" }
            div { class: "switch-row",
                div { class: "switch-words",
                    p { class: "switch-title", id: TITLE_ID, "{words.plain(text::TITLE)}" }
                    p { class: "switch-text", id: TEXT_ID, "{words.plain(text::TEXT)}" }
                }
                match strangers.read {
                    Setting::Known(on) => rsx! {
                        Switch {
                            control: ShellControl::Strangers(StrangersPress::Switch),
                            on,
                            busy,
                            title: TITLE_ID,
                            text: TEXT_ID,
                        }
                    },
                    Setting::NotRead | Setting::Failed(_) => rsx! {},
                }
            }
            if let Setting::Failed(_) = strangers.read {
                NoteLine { kind: NoteKind::Warn, text: words.plain(text::NOT_READ) }
                div { class: "switch-choices",
                    Choose { control: ShellControl::Strangers(StrangersPress::On), on: true, busy }
                    Choose { control: ShellControl::Strangers(StrangersPress::Off), on: false, busy }
                }
            }
            if strangers.not_saved {
                NoteLine { kind: NoteKind::Danger, text: words.plain(text::NOT_SAVED) }
            }
            ul { class: "switch-facts",
                li { "{words.plain(text::ADDED)}" }
                li { "{words.plain(text::DROPPED_TOO)}" }
                li { "{words.plain(text::LIST)}" }
                li { "{words.plain(text::DEVICE)}" }
                li { "{words.plain(text::NOT_BLOCK)}" }
            }
            if strangers.refuses() {
                NoteLine { kind: NoteKind::Info, text: words.plain(text::ON_NOTE) }
            }
        }
    }
}

/// A switch, showing `on`, that presses `control`; `title` and `text` are the
/// ids of its name and of its description. While a call runs it is `busy`: it
/// belongs to no form, so no press does anything, and it keeps the focus.
#[component]
pub(super) fn Switch(
    control: ShellControl,
    on: bool,
    #[props(default)] busy: bool,
    title: &'static str,
    text: &'static str,
) -> Element {
    let words = texts();
    let state = if on { setting::ON } else { setting::OFF };
    rsx! {
        span { class: "switch-state", "aria-hidden": "true", "{words.plain(state)}" }
        button {
            r#type: if busy { "button" } else { "submit" },
            class: "switch",
            role: "switch",
            form: control.form().filter(|_| !busy),
            "aria-checked": if on { "true" } else { "false" },
            "aria-disabled": busy.then_some("true"),
            "aria-labelledby": title,
            "aria-describedby": text,
            span { class: "switch-knob" }
        }
        Fixed { control }
    }
}

/// The button that sets the setting to `on` while its value cannot be read.
#[component]
fn Choose(control: ShellControl, on: bool, busy: bool) -> Element {
    let label = if on { text::ON } else { text::OFF };
    rsx! {
        Button {
            kind: ButtonKind::Neutral,
            label: texts().plain(label),
            form: control.form(),
            described: TITLE_ID.to_owned(),
            small: true,
            waiting: busy,
        }
        Fixed { control }
    }
}
