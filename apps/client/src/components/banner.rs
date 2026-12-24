// SPDX-License-Identifier: AGPL-3.0-only
//! The protection banner: the warning that stays at the top of the window, on
//! every screen, while the device protects its data with the password alone, or
//! while its protection is not known.
//!
//! It has no close control and nothing switches it off. Which level asks for
//! which words is decided in one place, `protection_banner` of the model; the
//! words arrive as props.

use dioxus::prelude::*;

use super::note::{Note, NoteKind};
use crate::text::Message;

/// The banner, as a warning notice in the top row of the window.
#[component]
pub fn TierBanner(title: Message, text: Message) -> Element {
    rsx! {
        div { class: "tier-banner",
            Note { kind: NoteKind::Warn, title, text }
        }
    }
}
