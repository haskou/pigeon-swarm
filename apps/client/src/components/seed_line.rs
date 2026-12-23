// SPDX-License-Identifier: AGPL-3.0-only
//! The sentence about the recovery seed, on its own tinted box: what a change
//! of the devices that the person did not make means.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;

/// The box with the sentence `text`.
#[component]
pub fn SeedLine(text: Message) -> Element {
    // Not built yet: the link to the guide about an exposed seed.
    rsx! {
        div { class: "seed-line", role: "note",
            Icon { name: IconName::Key, size: IconSize::Px17 }
            p { class: "seed-line-text", "{text}" }
        }
    }
}
