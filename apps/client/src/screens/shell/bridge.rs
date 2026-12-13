// SPDX-License-Identifier: AGPL-3.0-only
//! The boxes of the shell that draw words written in the code.
//!
//! The twins of the first-run `NoticeBox` and `Unbuilt`, for the notices and
//! parts of [`crate::model::shell::bridge`]. They go with it.

use dioxus::prelude::*;

use crate::components::marker::{MarkerKind, TodoMarker};
use crate::components::note::{Note, NoteKind};
use crate::model::first_run::strings::Tone;
use crate::model::shell::bridge::{NotBuilt, Notice};

/// A notice of the shell, drawn as its box.
#[component]
pub(crate) fn NoticeBox(notice: Notice) -> Element {
    let kind = match notice.tone {
        Tone::Info => NoteKind::Info,
        Tone::Warn => NoteKind::Warn,
        Tone::Danger => NoteKind::Danger,
    };
    rsx! {
        Note { kind, title: notice.title, text: notice.text }
    }
}

/// The marker of a part of the shell that is not built yet.
#[component]
pub(crate) fn Unbuilt(
    part: NotBuilt,
    #[props(default)] kind: MarkerKind,
    #[props(default)] anchor: Option<&'static str>,
) -> Element {
    rsx! {
        TodoMarker { what: part.what, kind, anchor }
    }
}
