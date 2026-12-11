// SPDX-License-Identifier: AGPL-3.0-only
//! The not-built marker and the development notice.
//!
//! [`TodoMarker`] is drawn on or beside every control the client does not build
//! yet: an icon, the words "Not built yet" and the id of the card that builds
//! the part, so it never relies on colour. It is a tab stop named
//! "Not built yet: `<what>`". The control beside it is a sibling, is described by
//! the marker and does nothing when used. The code beside every marker has a
//! `TODO` comment with the same card id. A part that protects the person is
//! never a marker (see [`crate::card`]).
//!
//! [`DevBuildNotice`] is the notice of an unsigned build. It stays on every
//! screen of account creation and cannot be closed.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use crate::card::CardRef;
use crate::todo_card;

/// The words of every marker.
pub const NOT_BUILT: &str = "Not built yet";

/// The words of the development notice.
pub const DEV_BUILD_NOTICE: &str = "Development build, test accounts only";

/// The card that removes the development notice.
// TODO(PS-1838): remove the notice when the build is signed and notarized.
pub const DEV_BUILD_CARD: CardRef = todo_card!("PS-1838");

/// The size of a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MarkerKind {
    /// A small pill on or beside one control. What is not built is the name of
    /// the tab stop and the tooltip.
    #[default]
    Inline,
    /// A card in the place of a whole part, with one line that says what is
    /// not built.
    Panel,
}

/// The marker of a part that is not built yet.
///
/// - `card`: the card that builds the part.
/// - `what`: the part, in a few words; it names the marker for assistive
///   technology and is the visible line of a panel.
/// - `anchor`: the id of the marker, so the control beside it can name it as
///   its description.
#[component]
pub fn TodoMarker(
    card: CardRef,
    what: String,
    #[props(default)] kind: MarkerKind,
    #[props(default)] anchor: Option<&'static str>,
) -> Element {
    let name = format!("{NOT_BUILT}: {what}");
    match kind {
        MarkerKind::Inline => rsx! {
            span {
                class: "todo-marker",
                id: anchor,
                role: "note",
                tabindex: "0",
                title: "{what}",
                "aria-label": name,
                "data-card": card.id(),
                Icon { name: IconName::Build, size: IconSize::Px14 }
                span { "{NOT_BUILT}" }
                span { class: "todo-card", "{card.id()}" }
            }
        },
        MarkerKind::Panel => rsx! {
            div {
                class: "todo-panel",
                id: anchor,
                role: "note",
                tabindex: "0",
                "aria-label": name,
                "data-card": card.id(),
                span { class: "todo-badge",
                    Icon { name: IconName::Build, size: IconSize::Px22 }
                }
                span { class: "todo-panel-words",
                    span { class: "todo-panel-label", "{NOT_BUILT}" }
                    span { class: "todo-panel-detail", "{what}" }
                }
                span { class: "todo-card", "{card.id()}" }
            }
        },
    }
}

/// The notice of a development build, at the end of the top row of the window.
#[component]
pub fn DevBuildNotice() -> Element {
    rsx! {
        p { class: "dev-notice", role: "note", "data-card": DEV_BUILD_CARD.id(),
            Icon { name: IconName::Build, size: IconSize::Px14 }
            span { "{DEV_BUILD_NOTICE}" }
            span { class: "todo-card", "{DEV_BUILD_CARD.id()}" }
        }
    }
}
