// SPDX-License-Identifier: AGPL-3.0-only
//! The screen that says that this device was removed from its account: what it
//! can still do, and what a change that the person did not make means. It says
//! neither who removed the device nor what happened to the messages elsewhere.

use dioxus::prelude::*;

use super::{Fixed, RemovedControl};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::seed_line::SeedLine;
use crate::components::texts::texts;
use crate::text::notices::{seed, this_device};
use crate::text::shell::{notice, side};

/// The card. While the account is being locked both buttons are off.
#[component]
pub fn RemovedNotice(locking: bool) -> Element {
    let words = texts();
    rsx! {
        div { class: "stage",
            main { class: "window",
                GateCard { width: GateWidth::Broad,
                    GateAlert { text: words.plain(notice::OPEN_DEVICE_REMOVED_TITLE), focus: true }
                    GateText { text: words.plain(this_device::REMOVED_TEXT) }
                    SeedLine { text: words.plain(seed::LINE) }
                    Footer {
                        start: rsx! {
                            ActionButton {
                                form: RemovedControl::Lock.form().unwrap_or_default(),
                                kind: ButtonKind::Neutral,
                                label: words.plain(side::USER_MENU_LOCK),
                                busy: locking,
                            }
                        },
                        end: rsx! {
                            ActionButton {
                                form: RemovedControl::Read.form().unwrap_or_default(),
                                kind: ButtonKind::Neutral,
                                label: words.plain(this_device::READ),
                                busy: locking,
                            }
                        },
                    }
                }
                Fixed { control: RemovedControl::Lock }
                Fixed { control: RemovedControl::Read }
            }
        }
    }
}
