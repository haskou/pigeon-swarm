// SPDX-License-Identifier: AGPL-3.0-only
//! The notice: an icon, a title and a sentence on a tinted bar. A notice under
//! a heading that says the same has no title of its own.
//!
//! A notice never relies on colour alone: the icon and the words carry it. It
//! is no live region: assistive technology reads it in the order of the page.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use super::texts::texts;
use super::untrusted::Sentence;
use crate::text::look::{Line, Notice, PersonNotice, Tone};
use crate::text::{Message, Named, UserText};

/// The weight of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    /// Something to know.
    Info,
    /// Something to look at before going on.
    Warn,
    /// Something that stopped, failed or cannot be undone.
    Danger,
}

impl NoteKind {
    /// Every kind, for a test that walks them.
    pub const ALL: [Self; 3] = [Self::Info, Self::Warn, Self::Danger];

    /// The kind of a notice of the tone `tone`.
    #[must_use]
    pub const fn of(tone: Tone) -> Self {
        match tone {
            Tone::Info => Self::Info,
            Tone::Warn => Self::Warn,
            Tone::Danger => Self::Danger,
        }
    }

    /// The classes of the style sheet for this kind.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Info => "note info",
            Self::Warn => "note warn",
            Self::Danger => "note danger",
        }
    }

    /// The icon of this kind.
    #[must_use]
    pub const fn icon(self) -> IconName {
        match self {
            Self::Info => IconName::Info,
            Self::Warn | Self::Danger => IconName::Alert,
        }
    }
}

/// A notice with a title, where it has one, and a sentence. `icon` replaces the
/// icon of the kind; `more` holds the sentences after it in the same paragraph.
#[component]
pub fn Note(
    kind: NoteKind,
    #[props(default)] title: Option<Message>,
    text: Message,
    #[props(default)] icon: Option<IconName>,
    #[props(default)] more: Vec<Message>,
) -> Element {
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: icon.unwrap_or_else(|| kind.icon()), size: IconSize::Px17 }
            div { class: "note-words",
                if let Some(title) = title {
                    p { class: "note-title", "{title}" }
                }
                p { class: "note-text",
                    "{text}"
                    for sentence in more {
                        " {sentence}"
                    }
                }
            }
        }
    }
}

/// The box of `notice`: the words the model picked, in their tone.
#[component]
pub fn NoticeBox(notice: Notice) -> Element {
    let words = texts();
    rsx! {
        Note {
            kind: NoteKind::of(notice.tone),
            title: words.plain(notice.title),
            text: words.plain(notice.text),
        }
    }
}

/// A notice of one sentence. `icon` replaces the icon of the kind.
#[component]
pub fn NoteLine(
    kind: NoteKind,
    text: Message,
    #[props(default)] icon: Option<IconName>,
) -> Element {
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: icon.unwrap_or_else(|| kind.icon()), size: IconSize::Px17 }
            p { class: "note-text", "{text}" }
        }
    }
}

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

/// A notice with `name` in its title or its sentence: the markup of
/// [`Note`], with the name isolated.
#[component]
pub fn PersonNote(notice: PersonNotice, name: UserText) -> Element {
    let kind = NoteKind::of(notice.tone);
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
