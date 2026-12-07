// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed, shown.
//!
//! The seed is drawn from the node the root of the flow holds. The root hands
//! it to [`seed_shown_view`] for one draw: this is a plain function and no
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
use super::{Act, Flow, NoticeBox, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::checkbox::Checkbox;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::model::first_run::SeedShown;
use crate::model::first_run::strings::{self, SetupStep, seed as text};

/// The screen in the state `state`, around `seed`, the node of the seed.
/// `flow` is the way from its form to the root. Called by the root of the
/// flow only, inside its own draw.
pub(super) fn seed_shown_view(state: SeedShown, flow: Flow, seed: Option<Element>) -> Element {
    let (new_seed, covered) = match state {
        SeedShown::Shown { new_seed, .. } => (new_seed, false),
        SeedShown::CancelAsked { new_seed, .. } => (new_seed, true),
    };
    let warning = if new_seed {
        text::NEW_SEED
    } else {
        text::KEEP_OFFLINE
    };
    let frame = if covered {
        "seed-stage covered"
    } else {
        "seed-stage"
    };
    rsx! {
        div { class: frame,
            GateCard { width: GateWidth::Wide,
                StepLine { text: strings::step_line(SetupStep::Seed) }
                GateTitle { text: text::TITLE }
                NoticeBox { notice: warning }
                GateText { text: text::SHOWN_BODY }
                div { class: "seed", {seed} }
                p { class: "look-alikes", "{text::LOOK_ALIKES}" }
                form {
                    id: Control::SeedContinue.form(),
                    // Continue is drawn off until the box is ticked.
                    class: "stack gated",
                    onsubmit: move |event: FormEvent| flow.submit(Control::SeedContinue, &event),
                    Checkbox { name: forms::WRITTEN_DOWN, label: text::WRITTEN_DOWN, required: true }
                    Footer {
                        start: rsx! {
                            ActionButton {
                                form: Control::SeedShownCancel.form(),
                                kind: ButtonKind::Ghost,
                                label: strings::CANCEL_SETUP,
                            }
                        },
                        end: rsx! {
                            Button { kind: ButtonKind::Primary, label: strings::CONTINUE }
                        },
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
