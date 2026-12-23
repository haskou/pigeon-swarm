// SPDX-License-Identifier: AGPL-3.0-only
//! The box under a message that is not drawn whole: that it is longer, and the
//! button that shows one more piece.
//!
//! It stands outside the text of the message, with the icon and the button no
//! text can draw: a person can write the same sentence, and the place tells
//! the two apart.

use dioxus::prelude::*;

use super::button::{Button, ButtonKind};
use super::icon::{Icon, IconName, IconSize};
use super::texts::texts;
use crate::text::shell::chat as text;

/// The box. `form` is the id of its form, and a press calls `onmore`.
#[component]
pub fn CutNote(form: String, onmore: Callback<()>) -> Element {
    let words = texts();
    let sentence = format!("{form}-text");
    rsx! {
        form {
            id: form,
            class: "cut-note",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                onmore.call(());
            },
            Icon { name: IconName::Info, size: IconSize::Px16 }
            p { id: sentence.clone(), class: "cut-note-text", "{words.plain(text::CUT_TEXT)}" }
            Button {
                kind: ButtonKind::Neutral,
                label: words.plain(text::CUT_MORE),
                small: true,
                described: sentence.clone(),
            }
        }
    }
}
