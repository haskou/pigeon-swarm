// SPDX-License-Identifier: AGPL-3.0-only
//! The bullet list: short sentences, each after a small dot.

use dioxus::prelude::*;

use crate::text::Message;

/// The list, in the order given.
#[component]
pub fn Bullets(items: Vec<Message>) -> Element {
    rsx! {
        ul { class: "bullets",
            for item in items {
                li { class: "bullet",
                    span { class: "bullet-dot", "aria-hidden": "true" }
                    span { class: "bullet-text", "{item}" }
                }
            }
        }
    }
}
