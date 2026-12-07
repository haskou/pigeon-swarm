// SPDX-License-Identifier: AGPL-3.0-only
//! Small pieces the views of the contacts share: a sentence with a name in
//! it, a notice with a name in it, the chip of a trust, a fingerprint, and the
//! safety number.
//!
//! A name is always text the client did not write: it is drawn isolated in a
//! `bdi`, never in an attribute, and the words around it come from the typed
//! texts of the model.

use dioxus::prelude::*;

use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::NoteKind;
use crate::components::untrusted::Untrusted;
use crate::model::first_run::strings::Tone;
use crate::model::shell::strings::add::{FINGERPRINT, fingerprint};
use crate::model::shell::strings::trust::{ChipTone, chip};
use crate::model::shell::strings::{Framed, NamedNotice};
use crate::port::chat::{SafetyNumber, Trust};

/// The words of `framed`, with `name` isolated where it goes.
#[component]
pub fn FramedLine(framed: Framed, name: String) -> Element {
    rsx! {
        "{framed.before}"
        if let Some(after) = framed.after {
            Untrusted { text: name }
            "{after}"
        }
    }
}

/// The look of a notice of `tone`.
const fn note_kind(tone: Tone) -> NoteKind {
    match tone {
        Tone::Info => NoteKind::Info,
        Tone::Warn => NoteKind::Warn,
        Tone::Danger => NoteKind::Danger,
    }
}

/// A notice with `name` in its title or its sentence: the markup of
/// [`Note`](crate::components::note::Note), with the name isolated.
#[component]
pub fn NamedNote(notice: NamedNotice, name: String) -> Element {
    let kind = note_kind(notice.tone);
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: kind.icon(), size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title",
                    FramedLine { framed: notice.title, name: name.clone() }
                }
                p { class: "note-text",
                    FramedLine { framed: notice.text, name }
                }
            }
        }
    }
}

/// The chip of a tone.
#[must_use]
pub const fn chip_kind(tone: ChipTone) -> ChipKind {
    match tone {
        ChipTone::Ok => ChipKind::Ok,
        ChipTone::Warn => ChipKind::Warn,
    }
}

/// The icon of a chip of a tone: the alert on every warn chip, as the design
/// draws it; none on a good one.
#[must_use]
pub const fn chip_icon(tone: ChipTone) -> Option<IconName> {
    match tone {
        ChipTone::Ok => None,
        ChipTone::Warn => Some(IconName::Alert),
    }
}

/// The chip of the trust the account library stores.
#[component]
pub fn TrustChip(trust: Trust) -> Element {
    let (tone, label) = chip(trust);
    rsx! {
        Chip { kind: chip_kind(tone), label, icon: chip_icon(tone) }
    }
}

/// The fingerprint of an account: the first digits of its id.
#[component]
pub fn Fingerprint(hex: String) -> Element {
    rsx! {
        p { class: "fingerprint",
            span { class: "fingerprint-label", "{FINGERPRINT}" }
            span { class: "fingerprint-digits", "{fingerprint(&hex)}" }
        }
    }
}

/// The safety number, in its 12 groups of 5 digits.
#[component]
pub fn SafetyBlock(number: SafetyNumber) -> Element {
    rsx! {
        div { class: "safety-number",
            for (place, group) in number.groups().iter().enumerate() {
                span { key: "{place}", class: "safety-group", "{group}" }
            }
        }
    }
}
