// SPDX-License-Identifier: AGPL-3.0-only
//! How the words of a state are drawn: a notice with its weight, the tone of a
//! chip, and the marker of a part that is not built.
//!
//! The model picks one of these for a state, and a component draws it. Both
//! layers may name this module, so no screen maps a tone to a look of its own.

use super::{Key, Named, NoArgs};

/// How loud a notice is: the colour and the icon of its box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Something to know.
    Info,
    /// Something to act on, or a risk.
    Warn,
    /// Something failed or is lost.
    Danger,
}

/// How loud the chip of a state is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipTone {
    /// A good state.
    Good,
    /// A state that asks for nothing.
    Quiet,
    /// A state to look at.
    Warn,
}

/// The words of a notice box, as the keys of its title and its sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: Key<NoArgs>,
    /// Its sentence.
    pub text: Key<NoArgs>,
}

impl Notice {
    /// A notice of the tone `info`.
    #[must_use]
    pub const fn info(title: Key<NoArgs>, text: Key<NoArgs>) -> Self {
        Self {
            tone: Tone::Info,
            title,
            text,
        }
    }

    /// A notice of the tone `warn`.
    #[must_use]
    pub const fn warn(title: Key<NoArgs>, text: Key<NoArgs>) -> Self {
        Self {
            tone: Tone::Warn,
            title,
            text,
        }
    }

    /// A notice of the tone `danger`.
    #[must_use]
    pub const fn danger(title: Key<NoArgs>, text: Key<NoArgs>) -> Self {
        Self {
            tone: Tone::Danger,
            title,
            text,
        }
    }
}

/// One line of a notice: a message with no name, or one with the place of a
/// text the client did not write, which the screen puts there. That text is the
/// username of the user or the address of a node, never the name of another
/// person: a name can read as a sentence of the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// A message with no name in it.
    Plain(Key<NoArgs>),
    /// A message with the place of a username of the user or of an address.
    Named(Key<Named>),
}

/// A notice that may hold a username of the user, or the address of a node, in
/// its title or its sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonNotice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: Line,
    /// Its sentence.
    pub text: Line,
}

impl PersonNotice {
    /// A notice with the title `title` and the sentence `text`.
    #[must_use]
    pub const fn new(tone: Tone, title: Line, text: Line) -> Self {
        Self { tone, title, text }
    }

    /// A notice with neither.
    #[must_use]
    pub const fn plain(notice: Notice) -> Self {
        Self::new(
            notice.tone,
            Line::Plain(notice.title),
            Line::Plain(notice.text),
        )
    }
}

/// A part of a screen that is not built yet. The screen shows its marker; the
/// part does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotBuilt {
    /// What the part is, for the name of the marker.
    pub what: Key<NoArgs>,
}
