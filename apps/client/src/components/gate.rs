// SPDX-License-Identifier: AGPL-3.0-only
//! The gate card: the centred card every first-run screen is drawn in, with its
//! title, body text, step line and footer.

use dioxus::prelude::*;

use super::dialog::inert as inert_attribute;
use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;

/// The drawn width of a gate card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateWidth {
    /// 460 px: the welcome screen.
    Narrow,
    /// 560 px: every other screen.
    Regular,
    /// 600 px: the screens that show the seed.
    Wide,
    /// 640 px: the screens about the devices of the account.
    Broad,
}

impl GateWidth {
    /// The classes of the style sheet for this width.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Narrow => "gate gate-460",
            Self::Regular => "gate",
            Self::Wide => "gate gate-600",
            Self::Broad => "gate gate-640",
        }
    }
}

/// How a line of the card is aligned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Align {
    /// At the start of the line: every screen but the welcome.
    #[default]
    Start,
    /// In the middle: the welcome screen.
    Centre,
}

impl Align {
    /// The class the style sheet adds for this alignment.
    const fn class(self) -> &'static str {
        match self {
            Self::Start => "",
            Self::Centre => " centered",
        }
    }
}

/// The card. Its children are stacked with the gap of the design. `inert`
/// makes the whole card take no focus and no press: a dialog is open over it.
#[component]
pub fn GateCard(width: GateWidth, #[props(default)] inert: bool, children: Element) -> Element {
    rsx! {
        section { class: width.class(), "inert": inert_attribute(inert), {children} }
    }
}

/// The title of a card: the one heading of the screen. `focus` and `described`
/// are those of [`GateAlert`].
#[component]
pub fn GateTitle(
    text: Message,
    #[props(default)] align: Align,
    #[props(default)] focus: bool,
    #[props(default)] described: Option<&'static str>,
) -> Element {
    rsx! {
        h1 {
            class: "gate-title{align.class()}",
            tabindex: focus.then_some("-1"),
            autofocus: focus,
            "aria-describedby": described,
            "{text}"
        }
    }
}

/// The weight of the icon of an alert title.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertTone {
    /// Something went wrong or cannot be undone.
    #[default]
    Danger,
    /// Something to look at.
    Warn,
}

impl AlertTone {
    /// The class the style sheet adds for this tone.
    const fn class(self) -> &'static str {
        match self {
            Self::Danger => "",
            Self::Warn => " warn",
        }
    }
}

/// The title of a card that says something went wrong, with the alert icon.
/// `focus` gives it the focus when the card appears: it is read first, and the
/// keys Enter and Space do nothing there. `described` is the id of what stands
/// over it, so that is read with it.
#[component]
pub fn GateAlert(
    text: Message,
    #[props(default)] tone: AlertTone,
    #[props(default)] focus: bool,
    #[props(default)] described: Option<&'static str>,
) -> Element {
    rsx! {
        h1 {
            class: "gate-title gate-alert{tone.class()}",
            tabindex: focus.then_some("-1"),
            autofocus: focus,
            "aria-describedby": described,
            Icon { name: IconName::Alert, size: IconSize::Px24 }
            span { "{text}" }
        }
    }
}

/// A sentence of body text in a card.
#[component]
pub fn GateText(text: Message, #[props(default)] align: Align) -> Element {
    rsx! {
        p { class: "gate-text{align.class()}", "{text}" }
    }
}

/// The step line of a card, for example `Step 2 of 5`: the only progress
/// indicator of the first-run screens.
#[component]
pub fn StepLine(text: Message) -> Element {
    rsx! {
        p { class: "step-line", "{text}" }
    }
}

/// The footer of a card: one control at the start, a gap that takes the rest of
/// the row, one control at the end. Either side may be empty.
#[component]
pub fn Footer(start: Option<Element>, end: Option<Element>) -> Element {
    rsx! {
        div { class: "actions",
            {start}
            span { class: "actions-spacer" }
            {end}
        }
    }
}
