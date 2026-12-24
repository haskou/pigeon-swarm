// SPDX-License-Identifier: AGPL-3.0-only
//! The chip: a short label on a pill, with an optional icon.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;
use crate::text::look::ChipTone;

/// The look of a chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipKind {
    /// A good state: teal.
    Ok,
    /// A state to look at: orange.
    Warn,
    /// A plain fact: brand tint.
    Info,
    /// A neutral state: an outline and no fill.
    Line,
}

impl ChipKind {
    /// Every kind, for a test that walks them.
    pub const ALL: [Self; 4] = [Self::Ok, Self::Warn, Self::Info, Self::Line];

    /// The kind of a chip of the tone `tone`.
    #[must_use]
    pub const fn of(tone: ChipTone) -> Self {
        match tone {
            ChipTone::Good => Self::Ok,
            ChipTone::Quiet => Self::Line,
            ChipTone::Warn => Self::Warn,
        }
    }

    /// The classes of the style sheet for this kind.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Ok => "chip ok",
            Self::Warn => "chip warn",
            Self::Info => "chip info",
            Self::Line => "chip line",
        }
    }
}

/// A chip. The label says the state; the icon and the colour only repeat it.
#[component]
pub fn Chip(kind: ChipKind, label: Message, #[props(default)] icon: Option<IconName>) -> Element {
    rsx! {
        span { class: kind.class(),
            if let Some(name) = icon {
                Icon { name, size: IconSize::Px13 }
            }
            "{label}"
        }
    }
}
