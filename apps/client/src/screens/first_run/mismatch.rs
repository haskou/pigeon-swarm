// SPDX-License-Identifier: AGPL-3.0-only
//! The group did not match: the seed is discarded, and the only ways on are a
//! new seed or the stop of the setup. Nothing says which characters were
//! right, and the screen has no way back.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::Control;
use super::{Act, NoticeBox};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateCard, GateTitle, GateWidth, StepLine};
use crate::model::first_run::MismatchStep;
use crate::model::first_run::strings::{self, SetupStep, check as text};

/// The screen in the state `state`.
#[component]
pub fn MismatchView(state: MismatchStep) -> Element {
    let asked = match state {
        MismatchStep::Shown => false,
        MismatchStep::CancelAsked => true,
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Check) }
            GateTitle { text: text::MISMATCH_TITLE }
            NoticeBox { notice: text::MISMATCH }
            Footer {
                start: rsx! {
                    ActionButton {
                        form: Control::MismatchCancel.form(),
                        kind: ButtonKind::Ghost,
                        label: strings::CANCEL_SETUP,
                    }
                },
                end: rsx! {
                    ActionButton {
                        form: Control::MismatchNewSeed.form(),
                        kind: ButtonKind::Primary,
                        label: text::SHOW_A_NEW_SEED,
                    }
                },
            }
        }
        Act { control: Control::MismatchCancel }
        Act { control: Control::MismatchNewSeed }
        if asked {
            CancelDialog { keep: Control::MismatchKeepGoing, stop: Control::MismatchStop }
        }
    }
}
