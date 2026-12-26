// SPDX-License-Identifier: AGPL-3.0-only
//! The window of a start that was refused: one sentence and one button.
//!
//! It takes the notice and what the button does, and reads nothing but the
//! words of the page: no backend, no profile and no key store is in its reach.

use dioxus::prelude::*;

use crate::components::action::ActionForm;
use crate::components::button::{Button, ButtonKind};
use crate::components::gate::{Footer, GateCard, GateTitle, GateWidth};
use crate::components::texts::texts;
use crate::components::untrusted::Sentence;
use crate::start_refusal::RefusalNotice;
use crate::text::common::{controls, window};
use crate::text::start::refusal as key;
use crate::text::{Named, Part, Texts};

/// The id of the form of the one button.
pub const CLOSE_FORM: &str = "start-refusal-close";

/// The sentence of `notice`: the words, and the path in its place.
fn sentence(words: &Texts, notice: RefusalNotice) -> Vec<Part> {
    let (key, path) = match notice {
        RefusalNotice::InUse(path) => (key::IN_USE, path),
        RefusalNotice::LockBroken(path) => (key::LOCK_BROKEN, path),
        RefusalNotice::NotPrivate(path) => (key::NOT_PRIVATE, path),
        RefusalNotice::AccessNotChecked(path) => (key::ACCESS_NOT_CHECKED, path),
        RefusalNotice::SecondName(path) => (key::SECOND_NAME, path),
        RefusalNotice::Leftover(path) => (key::LEFTOVER, path),
        RefusalNotice::LinkOrFile(path) => (key::LINK_OR_FILE, path),
        RefusalNotice::NoAccess(path) => (key::NO_ACCESS, path),
        RefusalNotice::NoBase => return vec![Part::Words(words.plain(key::NO_BASE))],
        RefusalNotice::Settings(path) => (key::SETTINGS, path),
    };
    words.sentence(key, &Named, &[path])
}

/// The card with why the client did not start. The path is drawn as an
/// isolated text node; `on_close` is what the one button does.
#[component]
pub fn StartRefusalView(notice: RefusalNotice, on_close: EventHandler<()>) -> Element {
    let words = texts();
    rsx! {
        div { class: "flow",
            div { class: "stage",
                main { class: "window",
                    GateCard { width: GateWidth::Regular,
                        GateTitle { text: words.plain(window::TITLE) }
                        // `field-text` lets a long path wrap inside the card.
                        p { class: "gate-text field-text",
                            Sentence { parts: sentence(&words, notice) }
                        }
                        Footer {
                            end: rsx! {
                                ActionForm { id: CLOSE_FORM, onsubmit: move |_| on_close.call(()),
                                    Button {
                                        kind: ButtonKind::Primary,
                                        label: words.plain(controls::CLOSE),
                                        autofocus: true,
                                    }
                                }
                            },
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
