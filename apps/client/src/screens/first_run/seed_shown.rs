// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed, shown.
//!
//! The seed is drawn from the node the root of the flow holds. The root hands
//! it to `seed_shown_view` for one draw: this is a plain function and no
//! component, so the node is no prop and no context value, and no state here
//! holds seed text. The grid cannot be selected, the screen has no copy
//! control and no way back, and the root of the flow stops Copy and Cut for
//! the whole page while this screen is the stage. The warning stays above the
//! seed.
//!
//! While the question that stops the setup is open, the card of the seed is
//! not displayed and the backdrop of the question is opaque.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::Control;
use super::{Act, Flow, forms};
use crate::components::button::{Button, ButtonKind};
use crate::components::checkbox::Checkbox;
use crate::components::dialog::{EscapeScope, Opener};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::first_run::SeedShown;
use crate::model::first_run::strings::{self, SetupStep, seed as notices};
use crate::text::common::words as common;
use crate::text::first_run::{seed as key, steps};

/// The screen in the state `state`, around `seed`, the node of the seed.
/// `flow` is the way from its form to the root. Called by the root of the
/// flow only, inside its own draw.
pub(super) fn seed_shown_view(state: SeedShown, flow: Flow, seed: Option<Element>) -> Element {
    let words = texts();
    let (new_seed, covered) = match state {
        SeedShown::Shown { new_seed, .. } => (new_seed, false),
        SeedShown::CancelAsked { new_seed, .. } => (new_seed, true),
    };
    let warning = if new_seed {
        notices::NEW_SEED
    } else {
        notices::KEEP_OFFLINE
    };
    let frame = if covered {
        "seed-stage covered"
    } else {
        "seed-stage"
    };
    rsx! {
        div { class: frame,
            EscapeScope { active: !covered, on_escape: move |()| flow.press(Control::SeedShownCancel),
                GateCard { width: GateWidth::Wide, inert: covered,
                    StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Seed)) }
                    GateTitle { text: words.plain(key::TITLE) }
                    NoticeBox { notice: warning }
                    GateText { text: words.plain(key::SHOWN_BODY) }
                    p { class: "check-letters", "{words.plain(key::CHECK_LETTERS)}" }
                    div { class: "seed", {seed} }
                    p { class: "look-alikes", "{words.plain(key::LOOK_ALIKES)}" }
                    form {
                        id: Control::SeedContinue.form(),
                        // Continue is drawn off until the box is ticked.
                        class: "stack gated",
                        onsubmit: move |event: FormEvent| flow.submit(Control::SeedContinue, &event),
                        Checkbox { name: forms::WRITTEN_DOWN, label: words.plain(key::WRITTEN_DOWN), required: true }
                        Footer {
                            start: rsx! {
                                Opener {
                                    form: Control::SeedShownCancel.form(),
                                    kind: ButtonKind::Ghost,
                                    label: words.plain(common::CANCEL_SETUP),
                                }
                            },
                            end: rsx! {
                                Button { kind: ButtonKind::Primary, label: words.plain(common::CONTINUE) }
                            },
                        }
                    }
                }
            }
        }
        Act { control: Control::SeedShownCancel }
        if covered {
            CancelDialog { keep: Control::SeedShownKeepGoing, stop: Control::SeedShownStop }
        }
    }
}
