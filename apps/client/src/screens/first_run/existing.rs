// SPDX-License-Identifier: AGPL-3.0-only
//! "I already have an account": the two ways to bring an account to this
//! device. The link is not built yet: its row says so and does nothing.

use dioxus::prelude::*;

use super::Act;
use super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::marker::Unbuilt;
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, NotBuilt};
use crate::text::Message;
use crate::text::common::words as common;
use crate::text::first_run::existing as key;

/// The id of the marker of "Link with another device".
const LINK_MARKER: &str = "existing-link-marker";

/// One way in: a row that is the submit button of the form of `control`. A way
/// that is not built has its `marker`: the part and the id of the marker under
/// the row. The row is then announced as unavailable and described by it.
#[component]
pub(crate) fn ChoiceRow(
    control: Control,
    icon: IconName,
    title: Message,
    text: Message,
    #[props(default)] marker: Option<(NotBuilt, &'static str)>,
) -> Element {
    let anchor = marker.map(|(_, anchor)| anchor);
    let row = rsx! {
        button {
            r#type: "submit",
            class: "choice-row",
            form: control.form(),
            "aria-disabled": anchor.map(|_| "true"),
            "aria-describedby": anchor,
            Icon { name: icon, size: IconSize::Px22 }
            span { class: "choice-words",
                span { class: "choice-title", "{title}" }
                span { class: "choice-text", "{text}" }
            }
            Icon { name: IconName::Chevron, size: IconSize::Px16 }
        }
    };
    rsx! {
        if let Some((part, anchor)) = marker {
            div { class: "unbuilt",
                {row}
                Unbuilt { part, anchor }
            }
        } else {
            {row}
        }
        Act { control }
    }
}

/// The screen.
#[component]
pub fn ExistingView() -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(key::TITLE) }
            GateText { text: words.plain(key::BODY) }
            // Not built yet: link this device with another device of the account.
            ChoiceRow {
                control: Control::ExistingLink,
                icon: IconName::Device,
                title: words.plain(key::LINK_TITLE),
                text: words.plain(key::LINK_TEXT),
                marker: (strings::LINK_DEVICE, LINK_MARKER),
            }
            ChoiceRow {
                control: Control::ExistingRestore,
                icon: IconName::Key,
                title: words.plain(key::RESTORE_TITLE),
                text: words.plain(key::RESTORE_TEXT),
            }
            Footer {
                start: rsx! {
                    ActionButton {
                        form: Control::ExistingBack.form(),
                        kind: ButtonKind::Ghost,
                        label: words.plain(common::BACK),
                    }
                },
            }
        }
        Act { control: Control::ExistingBack }
    }
}
