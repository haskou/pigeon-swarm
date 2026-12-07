// SPDX-License-Identifier: AGPL-3.0-only
//! The code box: a code to write down, in the code face, with a label and a
//! help line.
//!
//! For a screen reader the box is one tab stop whose name is `spoken`: the code
//! spelled character by character, built by the caller with the one spelling
//! function of the client. The visible characters are hidden from assistive
//! technology, and the box is no live region: the code is read only when the
//! box has the focus.

use dioxus::prelude::*;

/// A code with its label, its spoken form and a help line.
#[component]
pub fn CodeBox(label: String, value: String, spoken: String, help: String) -> Element {
    rsx! {
        div { class: "code-box",
            span { class: "code-label", "{label}" }
            div { class: "code-value", tabindex: "0", "aria-label": spoken,
                span { "aria-hidden": "true", "{value}" }
            }
            p { class: "code-help", "{help}" }
        }
    }
}
