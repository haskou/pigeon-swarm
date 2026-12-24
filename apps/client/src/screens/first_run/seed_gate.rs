// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed, before it is shown: what the seed is, what to have
//! ready, and the one button that shows it. The screen holds no seed text and
//! has no way back.

use dioxus::prelude::*;

use super::cancel_dialog::CancelDialog;
use super::handlers::Control;
use super::{Act, Flow};
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::ButtonKind;
use crate::components::dialog::{EscapeScope, Opener};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, SetupStep, seed as notices};
use crate::model::first_run::{SeedGate, SeedHistory};
use crate::text::common::words as common;
use crate::text::first_run::{seed as key, steps};

/// The screen in the state `state`. `history` is what happened to an earlier
/// seed of this flow: the screen says when the next seed is a new one.
#[component]
pub fn SeedGateView(state: SeedGate, history: SeedHistory) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let (fault, asked) = match state {
        SeedGate::Idle { fault } => (fault, false),
        SeedGate::CancelAsked { fault } => (fault, true),
    };
    rsx! {
        EscapeScope { active: !asked, on_escape: move |()| flow.press(Control::SeedGateCancel),
            GateCard { width: GateWidth::Regular, inert: asked,
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Seed)) }
                GateTitle { text: words.plain(key::TITLE) }
                if let Some(notice) = notices::history(history) {
                    NoticeBox { notice }
                }
                if let Some(fault) = fault {
                    NoticeBox { notice: notices::fault(fault) }
                }
                GateText { text: words.plain(key::GATE_BODY) }
                Bullets { items: notices::GATE_POINTS.map(|point| words.plain(point)).to_vec() }
                // A screen reader cannot be detected without script, so the
                // warning for its users is always here, for them only.
                div { class: "for-assistive",
                    p { "{words.plain(notices::SCREEN_READER.title)}" }
                    p { "{words.plain(notices::SCREEN_READER.text)}" }
                }
                Footer {
                    start: rsx! {
                        Opener {
                            form: Control::SeedGateCancel.form(),
                            kind: ButtonKind::Ghost,
                            label: words.plain(common::CANCEL_SETUP),
                        }
                    },
                    end: rsx! {
                        ActionButton {
                            form: Control::SeedShow.form(),
                            kind: ButtonKind::Primary,
                            label: words.plain(key::SHOW_MY_SEED),
                        }
                    },
                }
            }
        }
        Act { control: Control::SeedGateCancel }
        Act { control: Control::SeedShow }
        if asked {
            CancelDialog { keep: Control::SeedGateKeepGoing, stop: Control::SeedGateStop }
        }
    }
}
