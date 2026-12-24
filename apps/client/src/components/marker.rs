// SPDX-License-Identifier: AGPL-3.0-only
//! The not-built marker and the development notice.
//!
//! [`TodoMarker`] is drawn on or beside every control the client does not build
//! yet: an icon and the words "Not built yet", so it never relies on colour. It
//! is a tab stop named "Not built yet: `<what>`". The control beside it is a
//! sibling, is described by the marker and does nothing when used. The code
//! next to a marker carries a `// Not built yet: <what>` line, with no
//! tracker id. A part that protects the person (a security control) is never
//! a marker: it is built, or the flow that needs it refuses.
//!
//! [`DevBuildNotice`] is the notice of an unsigned build. It stays on every
//! screen of account creation and cannot be closed.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use super::texts::texts;
use crate::text::common::marker;
use crate::text::look::NotBuilt;
use crate::text::{Key, NoArgs};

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
/// - `what`: the message that names the part, in a few words; it names the
///   marker for assistive technology and is the visible line of a panel.
/// - `anchor`: the id of the marker, so the control beside it can name it as
///   its description.
#[component]
pub fn TodoMarker(
    what: Key<NoArgs>,
    #[props(default)] kind: MarkerKind,
    #[props(default)] anchor: Option<String>,
) -> Element {
    let words = texts();
    let not_built = words.plain(marker::NOT_BUILT);
    let name = words.filled(marker::NOT_BUILT_LABEL, what);
    let what = words.plain(what);
    match kind {
        MarkerKind::Inline => rsx! {
            span {
                class: "todo-marker",
                id: anchor,
                role: "note",
                tabindex: "0",
                title: "{what}",
                "aria-label": name,
                Icon { name: IconName::Build, size: IconSize::Px14 }
                span { "{not_built}" }
            }
        },
        MarkerKind::Panel => rsx! {
            div {
                class: "todo-panel",
                id: anchor,
                role: "note",
                tabindex: "0",
                "aria-label": name,
                span { class: "todo-badge",
                    Icon { name: IconName::Build, size: IconSize::Px22 }
                }
                span { class: "todo-panel-words",
                    span { class: "todo-panel-label", "{not_built}" }
                    span { class: "todo-panel-detail", "{what}" }
                }
            }
        },
    }
}

/// The marker of `part`, a part that the model names as not built.
#[component]
pub fn Unbuilt(
    part: NotBuilt,
    #[props(default)] kind: MarkerKind,
    #[props(default)] anchor: Option<String>,
) -> Element {
    rsx! {
        TodoMarker { what: part.what, kind, anchor }
    }
}

/// The notice of a development build, at the end of the top row of the window.
/// It goes when the build is signed and notarized.
#[component]
pub fn DevBuildNotice() -> Element {
    let notice = texts().plain(marker::DEV_BUILD_NOTICE);
    rsx! {
        p { class: "dev-notice", role: "note",
            Icon { name: IconName::Build, size: IconSize::Px14 }
            span { "{notice}" }
        }
    }
}
