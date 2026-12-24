// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome screen: the logo, what the app is, and the two ways in.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, NoticeBox};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::gate::{Align, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::IconName;
use crate::components::logo::Logo;
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::model::first_run::strings::welcome as notices;
use crate::model::first_run::{Deleted, Welcome};
use crate::text::first_run::welcome as key;
use crate::text::removed::{delete, stopped};

/// The welcome screen in the state `state`.
///
/// While the backend looks at the profile folder (at the launch, and after
/// "Create a new account") the main button is off. On a system that this build
/// makes no account on, the screen says so above the two buttons. `deleted` is
/// what was just deleted from this device: a line over the logo says so, and
/// takes the focus.
#[component]
pub fn WelcomeView(state: Welcome, deleted: Option<Deleted>) -> Element {
    let (starting, notice) = match state {
        Welcome::Idle => (false, None),
        // The page of such a folder is not this one, and nothing starts in it.
        Welcome::Opening | Welcome::Starting | Welcome::Folder(_) => (true, None),
        Welcome::TargetRefused => (false, Some(notices::TARGET_REFUSED_NOTICE)),
        Welcome::Interrupted => (false, Some(notices::INTERRUPTED)),
    };
    let line = deleted.map(|deleted| match deleted {
        Deleted::Account => delete::DONE,
        Deleted::Remains => stopped::DONE,
    });
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Narrow,
            if let Some(line) = line {
                div { tabindex: "-1", autofocus: true, class: "deleted-line",
                    NoteLine {
                        kind: NoteKind::Info,
                        text: words.plain(line),
                        icon: IconName::Check,
                    }
                }
            }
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
