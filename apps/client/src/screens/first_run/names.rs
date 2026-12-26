// SPDX-License-Identifier: AGPL-3.0-only
//! How people see you: the display name, the username and who can find the
//! person in the public network.
//!
//! Nothing is heard while the form is filled. The webview keeps the two texts
//! and the choice, and the process learns them from the submit. What the
//! person typed is untrusted: after a refused submit it comes back as the
//! value of its field, never as markup.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Flow, forms};
use crate::components::button::{Button, ButtonKind};
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::Unbuilt;
use crate::components::note::{Note, NoteKind, NoticeBox, PersonNote};
use crate::components::radio::RadioCard;
use crate::components::texts::texts;
use crate::model::first_run::strings::names::{self as notices, Placed};
use crate::model::first_run::strings::{self, SetupStep};
use crate::model::first_run::{Names, NamesPhase};
use crate::model::username_words::{find_text, find_title};
use crate::port::chat::Findable;
use crate::text::first_run::{names as key, steps};
use crate::text::username::rules;
use crate::text::{Message, UserText};

/// The state of a field of the form: off while the backend publishes, in its
/// error state when the last submit left a sentence under it.
const fn field_state(busy: bool, refused: bool) -> FieldState {
    if busy {
        FieldState::Disabled
    } else if refused {
        FieldState::Error
    } else {
        FieldState::Ready
    }
}

/// The notice over the fields that says why the last submit did not finish, when
/// `fault` has its place there. `username` is the one that was refused, or else
/// the one that was typed.
#[component]
fn FaultNote(fault: Option<Placed>, username: String) -> Element {
    let words = texts();
    match fault {
        Some(Placed::Note(notice)) => rsx! {
            NoticeBox { notice }
        },
        Some(Placed::TooSoon(hours)) => rsx! {
            Note {
                kind: NoteKind::Warn,
                title: words.plain(rules::TOO_SOON_TITLE),
                text: words.words(rules::TOO_SOON_TEXT, &hours),
            }
        },
        Some(Placed::Named(notice)) => rsx! {
            PersonNote { notice, name: UserText::new(username) }
        },
        // Under the field.
        Some(Placed::DisplayNameHelp(_) | Placed::UsernameHelp(_)) | None => rsx! {},
    }
}

/// The screen in the state `state`. As in the design, it tells nothing of
/// the level of protection: the last screen does, beside the row "This
/// device is protected by", and a password-only device has its banner on
/// every screen.
#[component]
pub fn NamesView(state: Names) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let (fault, last, busy) = match state.phase {
        NamesPhase::Editing { fault, last } => (fault, last, false),
        NamesPhase::Publishing { entry, .. } => (None, Some(entry), true),
    };
    let (fault, refused) = fault.map_or((None, None), |refused| {
        (Some(notices::fault(refused.fault)), refused.name)
    });
    let (name_refused, username_refused) = match fault {
        Some(Placed::DisplayNameHelp(help)) => (Some(help), None),
        Some(Placed::UsernameHelp(help)) => (None, Some(help)),
        Some(Placed::Note(_) | Placed::TooSoon(_) | Placed::Named(_)) | None => (None, None),
    };
    let chosen = last
        .as_ref()
        .map_or(Findable::NotPublished, |entry| entry.findable);
    let display_name = last
        .as_ref()
        .map(|entry| entry.display_name.text().to_owned());
    let username = last.as_ref().map(|entry| entry.username.text().to_owned());
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Names)) }
            div { class: "head",
                GateTitle { text: words.plain(key::TITLE) }
                GateText { text: words.plain(key::BODY) }
            }
            FaultNote {
                fault,
                username: refused
                    .map(|name| name.text().to_owned())
                    .or_else(|| username.clone())
                    .unwrap_or_default(),
            }
            form {
                id: Control::NamesDone.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::NamesDone, &event),
                Field {
                    name: forms::DISPLAY_NAME,
                    label: words.plain(key::DISPLAY_NAME_LABEL),
                    help: words.plain(name_refused.unwrap_or(key::DISPLAY_NAME_HELP)),
                    value: display_name.map(UserText::new),
                    state: field_state(busy, name_refused.is_some()),
                    required: true,
                }
                Field {
                    name: forms::USERNAME,
                    label: words.plain(key::USERNAME_LABEL),
                    help: words.plain(username_refused.unwrap_or(key::USERNAME_HELP)),
                    value: username.map(UserText::new),
                    state: field_state(busy, username_refused.is_some()),
                    required: true,
                }
                // Not built yet: show the full username, with the part after
                // the #, which comes from the account. An inline marker, not a
                // panel: with the banner of a password-only device "Done" stays
                // in view in a window of 1440 by 900 (measured in WebKit). With
                // a fault note as well, or on a system-login device with a
                // refusal under the username, it does not: the window scrolls
                // to "Done", and focus reaches it.
                Unbuilt { part: strings::FULL_USERNAME }
                div { class: "find",
                    p { class: "find-title", "{words.plain(key::FIND_TITLE)}" }
                    p { class: "find-text", "{words.plain(key::FIND_TEXT)}" }
                    for findable in forms::FINDABLE_CHOICES {
                        RadioCard {
                            name: forms::FINDABLE,
                            value: forms::findable_value(findable),
                            title: words.plain(find_title(findable)),
                            text: find_text(findable)
                                .map_or_else(Message::empty, |sentence| words.plain(sentence)),
                            chosen: findable == chosen,
                        }
                    }
                }
                // In the page before the press, so the words are read once.
                Doing { now: busy.then_some(Work::SavingNames) }
                Footer {
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: words.plain(key::DONE), busy }
                    },
                }
            }
        }
    }
}
