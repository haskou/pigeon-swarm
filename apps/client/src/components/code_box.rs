// SPDX-License-Identifier: AGPL-3.0-only
//! The code box: a code to write down, in the code face, with a label and a
//! help line. A code that is copied has a button at its right, in the same
//! box, and its help line can be the answer to the press.
//!
//! For a screen reader the box is one tab stop whose name is `spoken`: the code
//! spelled character by character, built by the caller with the one spelling
//! function of the client. The visible characters are hidden from assistive
//! technology, and the code is no live region: it is read only when the box
//! has the focus.

use dioxus::prelude::*;

use crate::components::texts::texts;
use crate::text::copied::CopyAnswer;
use crate::text::first_run::node as copy;
use crate::text::{Message, UserText};

/// The line under a code box.
#[derive(Debug, Clone, PartialEq)]
pub enum Help {
    /// Words about the code. They are no status region.
    Words(Message),
    /// The answer of the Copy button of the box, in a status region. The line is
    /// in the page while it is empty too, so the answer is read aloud when it
    /// comes. It takes no text, so no name and no code can be read aloud here.
    Answer(CopyAnswer),
}

/// A code with its label, its spoken form and a help line.
///
/// - `whole`: a click selects the whole code, never a part of it.
/// - `button`: the button at the right of the code.
#[component]
pub fn CodeBox(
    label: Message,
    value: UserText,
    spoken: UserText,
    spoken_lang: &'static str,
    help: Help,
    #[props(default)] whole: bool,
    #[props(default)] button: Option<Element>,
) -> Element {
    let class = if whole {
        "code-value whole"
    } else {
        "code-value"
    };
    let (help, role) = match help {
        Help::Words(words) => (words, None),
        Help::Answer(answer) => {
            let said = match answer {
                CopyAnswer::Nothing => Message::empty(),
                CopyAnswer::Copied => texts().plain(copy::COPIED),
                CopyAnswer::NotCopied => texts().plain(copy::NOT_COPIED),
            };
            (said, Some("status"))
        }
    };
    let code = rsx! {
        div { class, tabindex: "0", lang: spoken_lang, "aria-label": spoken.as_str(),
            span { "aria-hidden": "true", "{value.as_str()}" }
        }
    };
    rsx! {
        div { class: "code-box",
            span { class: "code-label", "{label}" }
            if let Some(button) = button {
                div { class: "code-row", {code} {button} }
            } else {
                {code}
            }
            p { class: "code-help", role, "{help}" }
        }
    }
}
