// SPDX-License-Identifier: AGPL-3.0-only
//! The protection banner: the warning that stays at the top of the window, on
//! every screen, while the device protects its data with the password alone.
//!
//! It has no close control and nothing switches it off: a screen draws it for
//! as long as the tier of the device is the password-only one. The words arrive
//! as props and are the text of the key-store decision record.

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
