// SPDX-License-Identifier: AGPL-3.0-only
//! Small pieces the views of the contacts share: a line with a name in it, a
//! notice with a name in it, the chip of a trust, a fingerprint, and the
//! safety number.
//!
//! A name is always text the client did not write: it is drawn isolated in a
//! `bdi`, never in an attribute, at the place its message gives it. The words
//! around it come from the messages the model names by key.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::NoteKind;
use crate::components::texts::texts;
use crate::components::untrusted::Sentence;
use crate::model::first_run::strings::Tone;
use crate::model::shell::strings::trust::{ChipTone, chip};
use crate::model::shell::strings::{Line, PersonNotice, add::fingerprint};
use crate::port::chat::{SafetyNumber, Trust};
use crate::text::shell::{add, side};
use crate::text::{Named, UserText};

/// The words of `line`, with `name` isolated where the message puts it.
#[component]
pub fn LineView(line: Line, name: UserText) -> Element {
    let words = texts();
    match line {
        Line::Plain(key) => rsx! { "{words.plain(key)}" },
        Line::Named(key) => rsx! {
            Sentence { parts: words.sentence(key, &Named, &[name]) }
        },
    }
}

/// "Lock Pigeon Swarm", first in the foot of a dialog, while `waiting`: the
/// dialog waits for its call and cannot be closed, and the user menu behind it
/// is inert. It submits the one form of the lock, which the root of the shell
/// holds. A dialog that shows it gives another `step` when it comes and goes.
#[component]
pub fn LockWhile(waiting: bool) -> Element {
    let words = texts();
    rsx! {
        if waiting {
            div { class: "dialog-lock",
                ActionButton {
                    form: ShellControl::Lock.form().unwrap_or_default(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(side::USER_MENU_LOCK),
                    icon: IconName::Lock,
                }
            }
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
pub fn PersonNote(notice: PersonNotice, name: UserText) -> Element {
    let kind = note_kind(notice.tone);
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: kind.icon(), size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title",
                    LineView { line: notice.title, name: name.clone() }
                }
                p { class: "note-text",
                    LineView { line: notice.text, name }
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
        Chip { kind: chip_kind(tone), label: texts().plain(label), icon: chip_icon(tone) }
    }
}

/// The fingerprint of an account: the first digits of its id.
#[component]
pub fn Fingerprint(hex: String) -> Element {
    rsx! {
        p { class: "fingerprint",
            span { class: "fingerprint-label", "{texts().plain(add::FINGERPRINT)}" }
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
