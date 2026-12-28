// SPDX-License-Identifier: AGPL-3.0-only
//! The sentence about the recovery seed, on its own tinted box: what a change
//! of the devices that the person did not make means.

use dioxus::prelude::*;

use super::action::ActionButton;
use super::button::ButtonKind;
use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;

/// The box with the sentence `text` and, under it, the link `link` to what to
/// do now. The link submits the form `form`.
#[component]
pub fn SeedLine(text: Message, link: Message, form: &'static str) -> Element {
    rsx! {
        div { class: "seed-line", role: "note",
            Icon { name: IconName::Key, size: IconSize::Px17 }
            div { class: "seed-line-words",
                p { class: "seed-line-text", "{text}" }
                ActionButton { form, kind: ButtonKind::Link, label: link, small: true }
            }
        }
    }
}
