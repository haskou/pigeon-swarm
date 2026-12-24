// SPDX-License-Identifier: AGPL-3.0-only
//! The group did not match: the seed is discarded, and the only ways on are a
//! new seed or the stop of the setup. Nothing says which characters were
//! right, and the screen has no way back.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::Control;
use super::{Act, Flow};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{EscapeScope, Opener};
use crate::components::gate::{Footer, GateCard, GateTitle, GateWidth, StepLine};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::first_run::MismatchStep;
use crate::model::first_run::strings::{self, SetupStep, check as notices};
use crate::text::common::words as common;
use crate::text::first_run::{check as key, steps};

/// The screen in the state `state`.
#[component]
pub fn MismatchView(state: MismatchStep) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let asked = match state {
        MismatchStep::Shown => false,
        MismatchStep::CancelAsked => true,
    };
    rsx! {
        EscapeScope { active: !asked, on_escape: move |()| flow.press(Control::MismatchCancel),
            GateCard { width: GateWidth::Regular, inert: asked,
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Check)) }
                GateTitle { text: words.plain(key::MISMATCH_TITLE) }
                NoticeBox { notice: notices::MISMATCH }
                Footer {
                    start: rsx! {
                        Opener {
                            form: Control::MismatchCancel.form(),
                            kind: ButtonKind::Ghost,
                            label: words.plain(common::CANCEL_SETUP),
                        }
                    },
                    end: rsx! {
                        ActionButton {
                            form: Control::MismatchNewSeed.form(),
                            kind: ButtonKind::Primary,
                            label: words.plain(key::SHOW_A_NEW_SEED),
                        }
                    },
                }
            }
        }
        Act { control: Control::MismatchCancel }
        Act { control: Control::MismatchNewSeed }
        if asked {
            CancelDialog { keep: Control::MismatchKeepGoing, stop: Control::MismatchStop }
        }
    }
}
