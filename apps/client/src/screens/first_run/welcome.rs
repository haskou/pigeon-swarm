// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome screen: the logo, what the app is, and the two ways in.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, NoticeBox};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::gate::{Align, GateCard, GateText, GateTitle, GateWidth};
use crate::components::logo::Logo;
use crate::components::texts::texts;
use crate::model::first_run::Welcome;
use crate::model::first_run::strings::welcome as notices;
use crate::text::first_run::welcome as key;

/// The welcome screen in the state `state`.
///
/// While the backend looks at the profile folder (at the launch, and after
/// "Create a new account") the main button is off. When
/// the folder cannot take a new account the screen says why, above the two
/// buttons.
#[component]
pub fn WelcomeView(state: Welcome) -> Element {
    let (starting, notice) = match state {
        Welcome::Idle => (false, None),
        Welcome::Opening | Welcome::Starting => (true, None),
        Welcome::Refused(refusal) => (false, Some(notices::refusal(refusal))),
        Welcome::Interrupted => (false, Some(notices::INTERRUPTED)),
    };
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Narrow,
            div { class: "hero", Logo {} }
            GateTitle { text: words.plain(key::TITLE), align: Align::Centre }
            GateText { text: words.plain(key::BODY), align: Align::Centre }
            div { class: "fact-chips",
                Chip { kind: ChipKind::Info, label: words.plain(key::FACT_ENCRYPTED) }
                Chip { kind: ChipKind::Info, label: words.plain(key::FACT_NO_PHONE) }
            }
            if let Some(notice) = notice {
                NoticeBox { notice }
            }
            div { class: "choices",
                ActionButton {
                    form: Control::WelcomeCreate.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::CREATE),
                    wide: true,
                    busy: starting,
                }
                ActionButton {
                    form: Control::WelcomeExisting.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::EXISTING),
                    wide: true,
                }
            }
        }
        Act { control: Control::WelcomeCreate }
        Act { control: Control::WelcomeExisting }
    }
}
