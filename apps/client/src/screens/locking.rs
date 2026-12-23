// SPDX-License-Identifier: AGPL-3.0-only
//! The page from the press of "Lock" until the account is closed. It takes the
//! place of the whole window, holds nothing of the account and has nothing to
//! press. It never says that the app is locked: the keys are in memory until
//! the account is closed, and the unlock screen that follows says so.

use dioxus::prelude::*;

use crate::components::gate::{Align, GateCard, GateText, GateTitle, GateWidth};
use crate::components::logo::Logo;
use crate::components::marker::DevBuildNotice;
use crate::components::texts::texts;
use crate::text::shell::locking as key;

/// The id of the root element.
pub const LOCKING_ROOT: &str = "locking";

/// The id of the sentence under the title, which is read with the title.
const TEXT_ID: &str = "locking-text";

/// The page. Its title takes the focus, for the control that was pressed is
/// gone. It is no status region: words that come with their page are read by the
/// focus, once.
#[component]
pub fn LockingPage() -> Element {
    let words = texts();
    rsx! {
        div { id: LOCKING_ROOT, class: "shell",
            div { class: "top-row", DevBuildNotice {} }
            div { class: "stage",
                main { class: "window",
                    GateCard { width: GateWidth::Narrow,
                        div { class: "hero", Logo {} }
                        div { class: "unlock-status",
                            GateTitle {
                                text: words.plain(key::TITLE),
                                align: Align::Centre,
                                focus: true,
                                described: TEXT_ID,
                            }
                            div { id: TEXT_ID,
                                GateText { text: words.plain(key::TEXT), align: Align::Centre }
                            }
                        }
                    }
                }
            }
        }
    }
}
