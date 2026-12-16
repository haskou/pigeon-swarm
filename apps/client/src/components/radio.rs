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
#[component]
pub fn RadioCard(
    name: &'static str,
    value: &'static str,
    title: Message,
    text: Message,
    #[props(default)] chosen: bool,
) -> Element {
    rsx! {
        label { class: "radio-card",
            input {
                class: "radio-input",
                r#type: "radio",
                name,
                value,
                initial_checked: chosen,
            }
            span { class: "radio-dot", "aria-hidden": "true" }
            span { class: "radio-words",
                span { class: "radio-title", "{title}" }
                span { class: "radio-text", "{text}" }
            }
        }
    }
}
