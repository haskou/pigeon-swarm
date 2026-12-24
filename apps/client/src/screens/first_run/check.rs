// SPDX-License-Identifier: AGPL-3.0-only
//! Check your notes: one group of the seed is typed back.
//!
//! The answer is a secret field in a form of its own. The webview holds the
//! submit back until the field has four letters or digits, or five with the
//! check letter, so no character crosses to the process for that check; the
//! handler looks at the shape again. The form is replaced after every submit.
//! The warning that a wrong group costs the seed is on screen before the answer
//! is sent, and "Start again with a new seed" is always there. The screen has no
//! way back.
//! The Escape key opens the question that stops the setup; the screen draws no
//! button for it, so the element that hears Escape takes the focus back when the
//! question closes. What was typed stays in the field.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::{Control, Toggle};
use super::{Act, Flow, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::EscapeScope;
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::note::NoticeBox;
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::CheckNotes;
use crate::model::first_run::strings::{self, SetupStep, check as notices};
use crate::text::first_run::{check as key, steps};

/// The screen in the state `state`. `generation` is the key of the answer
/// form: a new value gives a new form with an empty field.
#[component]
pub fn CheckView(state: CheckNotes, generation: u64) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let numbered = notices::numbered(state.group);
    let (field, help) = if state.malformed {
        (FieldState::Error, key::ANSWER_MALFORMED)
    } else {
        (FieldState::Ready, key::ANSWER_HELP)
    };
    rsx! {
        EscapeScope {
            active: !state.asked,
            takes_back: true,
            on_escape: move |()| flow.press(Control::CheckCancel),
            GateCard { width: GateWidth::Regular, inert: state.asked,
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Check)) }
                GateTitle { text: words.plain(key::TITLE) }
                GateText { text: words.words(key::BODY, &numbered) }
                // One keyed item: a new generation replaces the form, so its
                // field comes back empty.
                for generation in std::iter::once(generation) {
                    form {
                        key: "{generation}",
                        id: Control::CheckSubmit.form(),
                        // Check is drawn off until the field holds a whole
                        // group.
                        class: "stack gated",
                        onsubmit: move |event: FormEvent| flow.submit(Control::CheckSubmit, &event),
                        SecretField {
                            name: forms::GROUP_ANSWER,
                            label: words.words(key::LABEL, &numbered),
                            shape: SecretShape::GroupAnswer,
                            revealed: state.reveal,
                            reveal_name: words.plain(key::SHOW_GROUP),
                            ontoggle: move |()| flow.toggle(Toggle::Answer),
                            placeholder: words.plain(key::ANSWER_PLACEHOLDER),
                            help: words.plain(help),
                            state: field,
                        }
                        NoticeBox { notice: notices::ONE_TRY }
                        Footer {
                            start: rsx! {
                                ActionButton {
                                    form: Control::CheckStartAgain.form(),
                                    kind: ButtonKind::Ghost,
                                    label: words.plain(key::START_AGAIN),
                                }
                            },
                            end: rsx! {
                                Button { kind: ButtonKind::Primary, label: words.plain(key::CHECK) }
                            },
                        }
                    }
                }
            }
        }
        Act { control: Control::CheckStartAgain }
        Act { control: Control::CheckCancel }
        if state.asked {
            CancelDialog { keep: Control::CheckKeepGoing, stop: Control::CheckStop }
        }
    }
}
