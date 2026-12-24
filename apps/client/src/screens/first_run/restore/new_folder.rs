// SPDX-License-Identifier: AGPL-3.0-only
//! How to restore beside an account that is in the folder: start the app with a
//! new folder. The screen names no seed field and no node, and nothing on it
//! writes or opens anything.
//!
//! The line to run is a constant of the messages with an example path. It never
//! holds a path of this computer, so no name of a folder can become part of a
//! command. It stands in an element that selects whole, as a contact card does.

use dioxus::prelude::*;

use super::super::Act;
use super::super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateText};
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::text::common::words as common;
use crate::text::first_run::restore_folder as key;
use crate::text::{Key, NoArgs};

/// The line that starts the app with another profile folder on the system the
/// app runs on, as a value of the root context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartLine {
    /// The program by its name: every system but macOS.
    Program,
    /// `open`, which starts a second app beside the one that runs: macOS.
    Bundle,
}

impl StartLine {
    /// The line of the system `os`, a name of `std::env::consts::OS`.
    #[must_use]
    pub fn of_system(os: &str) -> Self {
        if os == "macos" {
            Self::Bundle
        } else {
            Self::Program
        }
    }

    /// The line itself.
    const fn line(self) -> Key<NoArgs> {
        match self {
            Self::Program => key::LINE_LINUX,
            Self::Bundle => key::LINE_MACOS,
        }
    }

    /// What a start without the line opens.
    const fn without_it(self) -> Key<NoArgs> {
        match self {
            Self::Program => key::DOUBLE_CLICK_LINUX,
            Self::Bundle => key::DOUBLE_CLICK_MACOS,
        }
    }
}

/// The screen under its title.
#[component]
pub(super) fn NewFolder() -> Element {
    let words = texts();
    let start = use_context::<StartLine>();
    let points = [key::PATH, key::THEN, start.without_it(), key::NOTHING];
    rsx! {
        GateText { text: words.plain(key::TEXT) }
        div { class: "card-text", tabindex: "0", "{words.plain(start.line())}" }
        Bullets { items: points.map(|point| words.plain(point)).to_vec() }
        NoteLine { kind: NoteKind::Warn, text: words.plain(key::KEEP) }
        Footer {
            start: rsx! {
                ActionButton {
                    form: Control::RestoreBack.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(common::BACK),
                    autofocus: true,
                }
            },
        }
        Act { control: Control::RestoreBack }
    }
}
