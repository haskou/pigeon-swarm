// SPDX-License-Identifier: AGPL-3.0-only
//! The row that offers a step the person need not take: its words, and beside
//! them the button that asks before anything happens.

use dioxus::prelude::*;

use crate::text::Message;

/// The row with `title` over `text`. `children` hold the button and its form.
#[component]
pub fn OfferRow(title: Message, text: Message, children: Element) -> Element {
    rsx! {
        div { class: "below-form offer-row",
            div { class: "offer-words",
                p { class: "settings-card-strong", "{title}" }
                p { class: "note-text", "{text}" }
            }
            {children}
        }
    }
}
