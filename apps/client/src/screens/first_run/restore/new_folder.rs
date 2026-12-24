// SPDX-License-Identifier: AGPL-3.0-only
//! How to restore, or to use any account, beside what is in the folder: start
//! the app with a new folder. The screen names no seed field and no node, and
//! nothing on it writes or opens anything.
//!
//! The line to run is a [`StartLine`]. It stands in an element that selects
//! whole, as a contact card does.

use dioxus::prelude::*;

use super::super::Act;
use super::super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateText};
use crate::components::note::{NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::model::first_run::{CameFrom, FolderPage};
use crate::text::common::words as common;
use crate::text::first_run::start_line::StartLine;
use crate::text::first_run::{new_folder as any_account, restore_folder as key};
use crate::text::{Key, NoArgs};

/// What the screen says of the reason for a new folder.
#[derive(Clone, Copy)]
struct Reason {
    title: Key<NoArgs>,
    text: Key<NoArgs>,
    then: Key<NoArgs>,
    keep: Key<NoArgs>,
}

/// The reason of a person who came from `from`. A folder with a messages file
/// and no key file takes no account at all, so nothing there speaks of a restore
/// alone.
const fn reason(from: &CameFrom) -> Reason {
    match from {
        CameFrom::Folder(FolderPage::DatabaseAlone) => Reason {
            title: any_account::TITLE,
            text: any_account::TEXT,
            then: any_account::THEN,
            keep: any_account::KEEP,
        },
        CameFrom::ExistingAccount
        | CameFrom::Unlock(_)
        | CameFrom::Folder(_)
        | CameFrom::Endless(_) => Reason {
            title: key::TITLE,
            text: key::TEXT,
            then: key::THEN,
            keep: key::KEEP,
        },
    }
}

/// The title of the screen for a person who came from `from`.
pub(super) const fn title(from: &CameFrom) -> Key<NoArgs> {
    reason(from).title
}

/// The screen under its title, for a person who came from `from`.
#[component]
pub(super) fn NewFolder(from: CameFrom) -> Element {
    let words = texts();
    let start = use_context::<StartLine>();
    let said = reason(&from);
    let points = [key::PATH, said.then, start.without_it(), key::NOTHING];
    rsx! {
        GateText { text: words.plain(said.text) }
        div { class: "card-text", tabindex: "0", "{words.plain(start.line())}" }
        Bullets { items: points.map(|point| words.plain(point)).to_vec() }
        NoteLine { kind: NoteKind::Warn, text: words.plain(said.keep) }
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
