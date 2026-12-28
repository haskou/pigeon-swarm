// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of the message request on the page, in the panel.
//!
//! - Each is text of a stranger: one isolated paragraph for each line, a link in
//!   it goes nowhere, and a long one is cut as a message of a chat is
//!   ([`MessageBody`]). It is in no button, no title and no status region.
//! - Over each stands when it arrived on this device. No word here says when it
//!   was written: this device does not know.
//! - The words around them say what is not known: nothing says that a request
//!   has no message while some were not kept, or while they are being read.

use dioxus::prelude::*;

use super::conversation::offset_at;
use super::handlers::{ShellControl, more_form};
use super::{Desk, Fixed, OffsetHandle};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::components::untrusted::MessageBody;
use crate::model::shell::strings::requests::{counted, texts_note};
use crate::model::shell::time::{Received, clock, received};
use crate::model::shell::{Chosen, Cuts, MessageKey, Texts};
use crate::port::chat::{RequestText, RequestTexts, RequestTrust};
use crate::text::common::words as common;
use crate::text::requests::request;
use crate::text::shell::{chat, time};
use crate::text::{Message, UserText};

/// The messages of the request `chosen`: read, being read, or why not. `today`
/// is the local day of now.
#[component]
pub fn TextsPart(chosen: Chosen, today: Option<u64>) -> Element {
    let words = texts();
    match chosen.texts {
        Texts::Reading => rsx! {
            p { class: "requests-loading", "{words.plain(chat::LOADING)}" }
        },
        Texts::Failed(_) => rsx! {
            NoteLine { kind: NoteKind::Danger, text: words.plain(request::TEXTS_NOT_READ) }
            div {
                ActionButton {
                    form: ShellControl::RequestTextsRetry.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::TRY_AGAIN),
                    small: true,
                }
                Fixed { control: ShellControl::RequestTextsRetry }
            }
        },
        Texts::Held(held) => rsx! {
            HeldTexts { held, cuts: chosen.cuts, trust: chosen.line.trust, today }
        },
    }
}

/// The messages `held`, oldest first, with their label, the note under them, and
/// the line that says that some were not kept.
#[component]
fn HeldTexts(held: RequestTexts, cuts: Cuts, trust: RequestTrust, today: Option<u64>) -> Element {
    let words = texts();
    let count = held.texts.len();
    let many = count > 1;
    let label: Message = if many {
        words.words(request::MESSAGES_MANY, &counted(count))
    } else {
        words.plain(request::FIRST_MESSAGE)
    };
    rsx! {
        div { class: "request-texts",
            if count > 0 || !held.not_kept {
                p { class: "request-texts-label", id: LABEL_ID, "{label}" }
            }
            if count == 0 && !held.not_kept {
                p { class: "request-text none", "{words.plain(request::NO_TEXT)}" }
            }
            if count > 0 {
                // The box scrolls: it takes the focus, so the keyboard can move it.
                div {
                    class: "request-texts-box",
                    role: "group",
                    tabindex: "0",
                    "aria-labelledby": LABEL_ID,
                    for (place, one) in held.texts.into_iter().enumerate() {
                        OneText { key: "{place}", place, one, cuts: cuts.clone(), today }
                    }
                }
                p { class: "request-note", "{words.plain(texts_note(trust, many))}" }
            }
            if held.not_kept {
                p { class: "request-hint", "{words.plain(request::NOT_KEPT)}" }
            }
        }
    }
}

/// The id of the label of the messages.
const LABEL_ID: &str = "request-texts-label";

/// The message `one` at `place`, under when it arrived.
#[component]
fn OneText(place: usize, one: RequestText, cuts: Cuts, today: Option<u64>) -> Element {
    let desk = use_context::<Desk>();
    let key = MessageKey::Request(place);
    rsx! {
        div { class: "request-text",
            ArrivedLine { at_ms: one.time_ms, today }
            MessageBody {
                text: UserText::new(one.text.as_text().to_owned()),
                pieces: cuts.pieces(key),
                completed: cuts.completed(key),
                form: more_form(key, None),
                onmore: move |()| desk.press(ShellControl::MoreText(key)),
            }
        }
    }
}

/// When a message arrived on this device, in its own local time: the clock, and
/// the day in front of it when that is not `today`. As in a chat, no word says
/// what the time is of.
#[component]
fn ArrivedLine(at_ms: u64, today: Option<u64>) -> Element {
    let offsets = use_context::<OffsetHandle>().0;
    let words = texts();
    let offset = offset_at(&*offsets, at_ms);
    let clock = words.words(time::CLOCK, &clock(at_ms, offset));
    let day = match received(at_ms, offset, today) {
        Received::Today(_) => None,
        Received::Yesterday(_) => Some(words.plain(time::YESTERDAY)),
        Received::On(day) => Some(words.words(time::DAY, &day)),
    };
    rsx! {
        p { class: "request-text-time",
            if let Some(day) = day {
                "{day} "
            }
            "{clock}"
        }
    }
}
