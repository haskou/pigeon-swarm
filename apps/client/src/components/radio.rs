// SPDX-License-Identifier: AGPL-3.0-only
//! The radio card: one choice of a group, with a title and a sentence.
//!
//! The control is a native radio input, so the webview keeps the choice, moves
//! it with the arrow keys and sends it with the submit of the form. No event is
//! heard when the choice changes: the selected look comes from the style sheet
//! (`:checked`), and the process learns the choice from the submit.

use dioxus::prelude::*;

use crate::text::Message;

/// One choice of the group `name`. `value` is what the submit carries for the
/// group when this card is chosen; `chosen` marks the card that starts chosen.
/// `required` makes the webview hold the submit back while no card of the group
/// is chosen, and `disabled` takes the card out of the form while it is sent.
#[component]
pub fn RadioCard(
    name: &'static str,
    value: &'static str,
    title: Message,
    text: Message,
    #[props(default)] chosen: bool,
    #[props(default)] required: bool,
    #[props(default)] disabled: bool,
) -> Element {
    rsx! {
        label { class: "radio-card",
            input {
                class: "radio-input",
                r#type: "radio",
                name,
                value,
                initial_checked: chosen,
                required,
                disabled,
            }
            span { class: "radio-dot", "aria-hidden": "true" }
            span { class: "radio-words",
                span { class: "radio-title", "{title}" }
                span { class: "radio-text", "{text}" }
            }
        }
    }
}

/// A choice drawn as a radio card that is a submit button of the form `form`:
/// one press chooses it, so no Save button follows. The language in use is
/// `chosen`; the press of the one in use is a press like any other, and the
/// handler decides it changes nothing.
#[component]
pub fn ChoiceCard(
    form: &'static str,
    title: Message,
    text: Message,
    #[props(default)] chosen: bool,
) -> Element {
    let class = if chosen {
        "radio-card choice on"
    } else {
        "radio-card choice"
    };
    rsx! {
        button {
            r#type: "submit",
            form,
            class,
            role: "radio",
            "aria-checked": if chosen { "true" } else { "false" },
            span { class: "radio-dot", "aria-hidden": "true" }
            span { class: "radio-words",
                span { class: "radio-title", "{title}" }
                span { class: "radio-text", "{text}" }
            }
        }
    }
}
