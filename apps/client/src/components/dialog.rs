// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog: a question over the screen, with the safe answer easy to reach.
//!
//! - The backdrop and the close button are submit buttons of the form of the
//!   safe action (`dismiss`), so a click outside the dialog and a press on the
//!   cross both take the safe answer, with no click listener.
//! - An opaque backdrop hides everything under the dialog. The dialog over a
//!   seed uses it, so the seed cannot be read or captured from the dialog.
//! - The buttons of the foot are in the order of the design; the screen gives
//!   the safe one `autofocus`. Nothing is confirmed by a timer.
//!
//! Not built yet: Esc does not close a dialog. It needs a key listener, and a
//! page with a secret field has none.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use super::texts::texts;
use crate::text::Message;
use crate::text::common::controls;

/// What is under the dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backdrop {
    /// The screen stays visible, dimmed.
    SeeThrough,
    /// Nothing of the screen is visible.
    Opaque,
}

impl Backdrop {
    /// The classes of the layer for this backdrop.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::SeeThrough => "dialog-layer",
            Self::Opaque => "dialog-layer opaque",
        }
    }
}

/// The id of the title of the open dialog. One dialog is open at a time.
const TITLE_ID: &str = "dialog-title";

/// A dialog.
///
/// - `dismiss`: the id of the [`ActionForm`](super::action::ActionForm) of the
///   safe action.
/// - `children`: the body, as paragraphs.
/// - `actions`: the buttons of the foot.
#[component]
pub fn Dialog(
    title: Message,
    backdrop: Backdrop,
    dismiss: &'static str,
    actions: Element,
    children: Element,
) -> Element {
    let close = texts().plain(controls::CLOSE);
    rsx! {
        div { class: backdrop.class(),
            button {
                class: "dialog-backdrop",
                r#type: "submit",
                form: dismiss,
                tabindex: "-1",
                "aria-hidden": "true",
            }
            section {
                class: "dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": TITLE_ID,
                header { class: "dialog-head",
                    h2 { class: "dialog-title", id: TITLE_ID, "{title}" }
                    button {
                        class: "icon-button",
                        r#type: "submit",
                        form: dismiss,
                        "aria-label": close,
                        Icon { name: IconName::Close, size: IconSize::Px24 }
                    }
                }
                div { class: "dialog-body", {children} }
                footer { class: "dialog-foot", {actions} }
            }
        }
    }
}
