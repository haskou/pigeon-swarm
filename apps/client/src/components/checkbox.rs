// SPDX-License-Identifier: AGPL-3.0-only
//! The checkbox: a native tick box and its sentence; the whole row is the hit
//! area.
//!
//! No event is heard when the box is ticked. With `required` the webview holds
//! the submit of the form back until the box is ticked, and the style sheet
//! gives the main button of that form the off look meanwhile. The handler of
//! the submit checks the value again.

use dioxus::prelude::*;

use super::icon::{Icon, IconName, IconSize};
use crate::text::Message;

/// The value the submit carries for a ticked box.
pub const TICKED: &str = "yes";

/// A checkbox named `name` in its form. It starts not ticked.
#[component]
pub fn Checkbox(name: &'static str, label: Message, #[props(default)] required: bool) -> Element {
    rsx! {
        label { class: "checkbox",
            input {
                class: "checkbox-input",
                r#type: "checkbox",
                name,
                value: TICKED,
                required,
            }
            span { class: "checkbox-box", "aria-hidden": "true",
                Icon { name: IconName::Check, size: IconSize::Px14 }
            }
            span { class: "checkbox-label", "{label}" }
        }
    }
}
