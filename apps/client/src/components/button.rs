// SPDX-License-Identifier: AGPL-3.0-only
//! The button: a submit button of a form, in one of five kinds.
//!
//! A button here is never heard through a `click`: it submits a form, and the
//! form has the handler ([`ActionForm`](super::action::ActionForm), or the form
//! of the fields it sits in). A button outside its form names it with `form`.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;

/// The look of a button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    /// The one main action of a screen: filled with the brand colour.
    Primary,
    /// A second action of equal rank: a raised fill.
    Neutral,
    /// A way back or out: no fill, brand text.
    Ghost,
    /// An action that removes something: no fill, danger text.
    Danger,
    /// An action written as an underlined link.
    Link,
}

impl ButtonKind {
    /// Every kind, for a test that walks them.
    pub const ALL: [Self; 5] = [
        Self::Primary,
        Self::Neutral,
        Self::Ghost,
        Self::Danger,
        Self::Link,
    ];

    /// The class of the style sheet for this kind.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Neutral => "neutral",
            Self::Ghost => "ghost",
            Self::Danger => "danger",
            Self::Link => "link",
        }
    }
}

/// A submit button.
///
/// - `form`: the id of the form it submits when it does not sit inside it.
/// - `busy`: the stage is at work; the button is off and cannot be pressed
///   twice. The label then says what is going on.
/// - `wide`: the button takes the whole row.
/// - `autofocus`: the button takes the focus when it appears (the safe action
///   of a dialog).
/// - `marker`: the id of the not-built marker beside the button. The button is
///   then announced as unavailable and described by the marker; its form does
///   nothing.
/// - `described`: the id of the sentence that says what the button is about.
/// - `icon`: the icon before the label, hidden from assistive technology.
/// - `small`: the small button of the design (h 34, label support/strong).
/// - `spoken`: the name for assistive technology, when the label alone does not
///   say which of several buttons it is. It starts with the label.
#[component]
pub fn Button(
    kind: ButtonKind,
    label: Message,
    #[props(default)] form: Option<&'static str>,
    #[props(default)] busy: bool,
    #[props(default)] wide: bool,
    #[props(default)] autofocus: bool,
    #[props(default)] marker: Option<&'static str>,
    #[props(default)] described: Option<String>,
    #[props(default)] icon: Option<IconName>,
    #[props(default)] small: bool,
    #[props(default)] spoken: Option<Message>,
) -> Element {
    let wide_class = if wide { " wide" } else { "" };
    let small_class = if small { " small" } else { "" };
    let unavailable = marker.map(|_| "true");
    let spoken = spoken.as_ref().map(Message::as_str);
    rsx! {
        button {
            r#type: "submit",
            class: "button {kind.class()}{wide_class}{small_class}",
            form,
            disabled: busy,
            autofocus,
            "aria-label": spoken,
            "aria-disabled": unavailable,
            "aria-describedby": described.as_deref().or(marker),
            if let Some(name) = icon {
                Icon { name, size: IconSize::Px17 }
            }
            "{label}"
        }
    }
}
