// SPDX-License-Identifier: AGPL-3.0-only
//! New messages on the screen: the number of a chat row, the line over the
//! first new message, and the button that leads back to the newest one.
//!
//! - A message is new while this device did not show it. No text says that a
//!   message was read or seen, here or by the contact, and none says that there
//!   is nothing new.
//! - The number is the one of the account library. Above 99 no exact
//!   number is drawn.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::chat_row::RowNew;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::shell::FreshWords;
use crate::text::arguments::Counted;
use crate::text::shell::chat as text;
use crate::text::{Message, Texts};

/// The highest number that is drawn as it is.
const MOST_COUNTED: u64 = 99;

/// The id of the words that say where the button leads, for one that shows how
/// many messages are new.
const ABOUT: &str = "shell-newest-about";

/// `count` new messages in words; `None` for none.
fn new_messages(count: u64, words: &Texts) -> Option<Message> {
    match count {
        0 => None,
        1..=MOST_COUNTED => Some(words.words(text::NEW_COUNT, &Counted { count })),
        _ => Some(words.plain(text::NEW_MANY)),
    }
}

/// The number of a chat row with `count` new messages; `None` for none.
pub(super) fn row_new(count: u64, words: &Texts) -> Option<RowNew> {
    let shown = if count > MOST_COUNTED {
        words.plain(text::NEW_CAP).to_string()
    } else {
        count.to_string()
    };
    new_messages(count, words).map(|spoken| RowNew { shown, spoken })
}

/// The line across the chat over the first new message: text, no control.
#[component]
pub fn NewLine(fresh: FreshWords) -> Element {
    let words = texts();
    let said = match fresh {
        FreshWords::Here(count) => Some(words.words(text::NEW_LINE, &Counted { count })),
        FreshWords::Many(count) => new_messages(count, &words),
    };
    rsx! {
        if let Some(said) = said {
            div { class: "chat-new",
                p { class: "chat-new-label", "{said}" }
            }
        }
    }
}

/// The button over the end of the chat, drawn while the end is out of view.
/// `unread` is the number of new messages of the chat: with one, the button
/// says it, and where it leads is its description.
#[component]
pub fn WayBack(unread: u64) -> Element {
    let words = texts();
    let newest = words.plain(text::NEWEST);
    let count = new_messages(unread, &words);
    rsx! {
        div { class: "way-back",
            button {
                r#type: "submit",
                class: if count.is_some() { "way-back-button new" } else { "way-back-button" },
                form: ShellControl::Newest.form(),
                "aria-describedby": count.as_ref().map(|_| ABOUT),
                if let Some(count) = &count {
                    "{count}"
                } else {
                    "{newest}"
                }
                Icon { name: IconName::Down, size: IconSize::Px16 }
            }
            if count.is_some() {
                span { id: ABOUT, hidden: true, "{newest}" }
            }
            Fixed { control: ShellControl::Newest }
        }
    }
}
