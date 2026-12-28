// SPDX-License-Identifier: AGPL-3.0-only
//! The scroll box of a conversation, and the one status region beside it.
//!
//! - The box lays its one child out from its end, so it starts at the newest
//!   message and an older page grows it on the far side. Inside, the messages
//!   stand in the order they are read. No script moves it and no listener hears
//!   it scroll.
//! - A box that stands at its end follows it. When text is added there that
//!   the person did not see yet, [`HoldPlace`] keeps the view where it was,
//!   until the end mark drawn with that text answers.
//! - The box is a new element for each opening of a chat, so no chat starts
//!   where another one was left. It is a new one too when the view goes to the
//!   end, which is where a new box starts.
//! - The status region holds nothing, or a message of the client that takes no
//!   value: no word of a contact is read aloud unasked. Each press, and each
//!   message that is spoken of, writes a new element, so a text that repeats is
//!   spoken again. A dialog that has a
//!   region of its own makes the chat behind it inert, and this one is not in
//!   the page then.

use dioxus::prelude::*;

use crate::components::hold::HoldPlace;
use crate::components::texts::texts;
use crate::model::shell::{Conversation, Opened};
use crate::text::shell::chat as text;

/// The key of the box of `chat`. It never reaches the page.
fn stream_key(chat: &Conversation) -> String {
    format!(
        "{:?}-{}-{}",
        chat.with().bytes(),
        chat.opening(),
        chat.starts()
    )
}

/// The scroll box of `chat` around `children`, and its status region unless a
/// dialog over it has the one of the page: `speaks`.
#[component]
pub fn ChatStream(
    chat: Conversation,
    #[props(default = true)] speaks: bool,
    children: Element,
) -> Element {
    rsx! {
        for key in std::iter::once(stream_key(&chat)) {
            div {
                key: "{key}",
                class: if chat.hold().is_some() { "chat-stream held" } else { "chat-stream" },
                div { class: "chat-lines",
                    {children.clone()}
                    if chat.hold().is_some() {
                        HoldPlace {}
                    }
                }
            }
        }
        if speaks {
            Status { last: chat.cuts().last(), said: chat.said() }
        }
    }
}

/// The status region: that a message came, for the text numbered `said`, else
/// what the last press on "Show more of it" did.
#[component]
fn Status(last: Option<Opened>, said: Option<u64>) -> Element {
    let words = texts();
    rsx! {
        div { class: "for-assistive", role: "status",
            for number in said {
                p { key: "new-{number}", "{words.plain(text::SPOKEN_NEW)}" }
            }
            for last in last.filter(|_| said.is_none()) {
                p { key: "{last.press}",
                    if last.whole {
                        "{words.plain(text::CUT_SPOKEN_ALL)}"
                    } else {
                        "{words.plain(text::CUT_SPOKEN_MORE)}"
                    }
                }
            }
        }
    }
}
