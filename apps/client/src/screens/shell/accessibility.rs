// SPDX-License-Identifier: AGPL-3.0-only
//! The accessibility page of the settings: at which messages of a group a chat
//! draws the name, the avatar and the time. A press on a card is written before
//! the chat changes, so the page always shows what the next start does.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::note::{NoteKind, NoteLine};
use crate::components::radio::ChoiceCard;
use crate::components::texts::texts;
use crate::model::shell::StoredChoice;
use crate::port::senders::SenderPlace;
use crate::text::requests::setting;
use crate::text::shell::accessibility as text;
use crate::text::{Key, NoArgs};

/// The id of the title of the card: the name of the group of choices.
const CARD_ID: &str = "senders-card-title";

/// The title and the sentence of the choice `place`.
const fn words_of(place: SenderPlace) -> (Key<NoArgs>, Key<NoArgs>) {
    match place {
        SenderPlace::Each => (text::EACH_TITLE, text::EACH_TEXT),
        SenderPlace::First => (text::FIRST_TITLE, text::FIRST_TEXT),
        SenderPlace::Last => (text::LAST_TITLE, text::LAST_TEXT),
    }
}

/// The page, with the setting `senders`.
#[component]
pub fn AccessibilityView(senders: StoredChoice<SenderPlace>) -> Element {
    let words = texts();
    let cards = SenderPlace::ALL.into_iter().map(|place| {
        let (title, text) = words_of(place);
        let form = ShellControl::Senders(place).form().unwrap_or_default();
        rsx! {
            ChoiceCard {
                key: "{form}",
                form,
                title: words.plain(title),
                text: words.plain(text),
                chosen: senders.value == place,
            }
        }
    });
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", id: CARD_ID, "{words.plain(text::CARD)}" }
            p { class: "settings-card-text", "{words.plain(text::INTRO)}" }
            if senders.not_saved {
                NoteLine { kind: NoteKind::Danger, text: words.plain(setting::NOT_SAVED) }
            }
            div { role: "radiogroup", "aria-labelledby": CARD_ID, {cards} }
            ul { class: "switch-facts",
                li { "{words.plain(text::GROUP)}" }
                li { "{words.plain(text::READER)}" }
                li { "{words.plain(setting::DEVICE)}" }
            }
        }
        for place in SenderPlace::ALL {
            Fixed { key: "{place.tag()}", control: ShellControl::Senders(place) }
        }
    }
}
