// SPDX-License-Identifier: AGPL-3.0-only
//! The left bar: the Home button and nothing else in the first release.

use dioxus::prelude::*;

use super::logo::Logo;
use crate::text::Message;

/// The left bar, with the Home button. The button submits the form `form`;
/// `selected` draws the bar beside it.
#[component]
pub fn Rail(form: &'static str, label: Message, selected: bool) -> Element {
    let state = if selected { " selected" } else { "" };
    rsx! {
        nav { class: "rail",
            button {
                r#type: "submit",
                class: "rail-home{state}",
                form,
                "aria-label": label,
                "aria-current": selected.then_some("page"),
                Logo {}
            }
        }
    }
}
