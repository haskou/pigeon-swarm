// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed, before it is shown: what the seed is, what to have
//! ready, and the one button that shows it. The screen holds no seed text and
//! has no way back.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::Control;
use super::{Act, NoticeBox};
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::model::first_run::strings::{self, SetupStep, seed as text};
use crate::model::first_run::{SeedGate, SeedHistory};

/// The screen in the state `state`. `history` is what happened to an earlier
/// seed of this flow: the screen says when the next seed is a new one.
#[component]
pub fn SeedGateView(state: SeedGate, history: SeedHistory) -> Element {
    let (fault, asked) = match state {
        SeedGate::Idle { fault } => (fault, false),
        SeedGate::CancelAsked { fault } => (fault, true),
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Seed) }
            GateTitle { text: text::TITLE }
            if let Some(notice) = text::history(history) {
                NoticeBox { notice }
            }
            if let Some(fault) = fault {
                NoticeBox { notice: text::fault(fault) }
            }
            GateText { text: text::GATE_BODY }
            Bullets { items: text::GATE_POINTS.map(str::to_owned).to_vec() }
            // A screen reader cannot be detected without script, so the
            // warning for its users is always here, for them only.
            div { class: "for-assistive",
                p { "{text::SCREEN_READER.title}" }
                p { "{text::SCREEN_READER.text}" }
            }
            Footer {
                start: rsx! {
                    ActionButton {
                        form: Control::SeedGateCancel.form(),
                        kind: ButtonKind::Ghost,
                        label: strings::CANCEL_SETUP,
                    }
                },
                end: rsx! {
                    ActionButton {
                        form: Control::SeedShow.form(),
                        kind: ButtonKind::Primary,
                        label: text::SHOW_MY_SEED,
                    }
                },
            }
        }
        Act { control: Control::SeedGateCancel }
        Act { control: Control::SeedShow }
        if asked {
            CancelDialog { keep: Control::SeedGateKeepGoing, stop: Control::SeedGateStop }
        }
    }
}
