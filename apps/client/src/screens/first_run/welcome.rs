// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome screen: the logo, what the app is, and the two ways in.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, NoticeBox, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::gate::{Align, GateCard, GateText, GateTitle, GateWidth};
use crate::components::logo::Logo;
use crate::components::marker::MarkerKind;
use crate::model::first_run::strings::{self, welcome as text};
use crate::model::first_run::{StartRefusal, Welcome};

/// The welcome screen in the state `state`.
///
/// While the backend looks at the profile folder the main button is off. When
/// the folder cannot take a new account the screen says why, above the two
/// buttons.
#[component]
pub fn WelcomeView(state: Welcome) -> Element {
    let (starting, refusal) = match state {
        Welcome::Idle => (false, None),
        Welcome::Starting => (true, None),
        Welcome::Refused(refusal) => (false, Some(refusal)),
    };
    rsx! {
        GateCard { width: GateWidth::Narrow,
            div { class: "hero", Logo {} }
            GateTitle { text: text::TITLE, align: Align::Centre }
            GateText { text: text::BODY, align: Align::Centre }
            div { class: "fact-chips",
                Chip { kind: ChipKind::Info, label: text::FACT_ENCRYPTED }
                Chip { kind: ChipKind::Info, label: text::FACT_NO_PHONE }
            }
            if let Some(refusal) = refusal {
                NoticeBox { notice: text::refusal(refusal) }
                if refusal == StartRefusal::ProfileExists {
                    // TODO(PS-1818): unlock the account that is already in the
                    // profile folder.
                    Unbuilt { part: strings::UNLOCK_EXISTING, kind: MarkerKind::Panel }
                }
            }
            div { class: "choices",
                ActionButton {
                    form: Control::WelcomeCreate.form(),
                    kind: ButtonKind::Primary,
                    label: text::CREATE,
                    wide: true,
                    busy: starting,
                }
                ActionButton {
                    form: Control::WelcomeExisting.form(),
                    kind: ButtonKind::Neutral,
                    label: text::EXISTING,
                    wide: true,
                }
            }
        }
        Act { control: Control::WelcomeCreate }
        Act { control: Control::WelcomeExisting }
    }
}
