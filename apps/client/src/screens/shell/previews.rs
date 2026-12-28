// SPDX-License-Identifier: AGPL-3.0-only
//! The card of the privacy page with the switch of the last messages in the chat
//! list. A press is written before the list changes, so the switch always shows
//! what the next start does.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::strangers::Switch;
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::model::shell::StoredChoice;
use crate::text::requests::setting;
use crate::text::shell::previews as text;

/// The id of the title of the setting: the name of the switch.
const TITLE_ID: &str = "previews-title";

/// The id of what the setting does: the description of the switch.
const TEXT_ID: &str = "previews-text";

/// The card, with the setting `previews`.
#[component]
pub fn PreviewsCard(previews: StoredChoice<bool>) -> Element {
    let words = texts();
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(text::CARD)}" }
            div { class: "switch-row",
                div { class: "switch-words",
                    p { class: "switch-title", id: TITLE_ID, "{words.plain(text::TITLE)}" }
                    p { class: "switch-text", id: TEXT_ID, "{words.plain(text::TEXT)}" }
                }
                Switch {
                    control: ShellControl::Previews,
                    on: previews.value,
                    title: TITLE_ID,
                    text: TEXT_ID,
                }
            }
            if previews.not_saved {
                NoteLine { kind: NoteKind::Danger, text: words.plain(setting::NOT_SAVED) }
            }
            ul { class: "switch-facts",
                li { "{words.plain(text::STATE)}" }
                li { "{words.plain(setting::DEVICE)}" }
            }
        }
    }
}
