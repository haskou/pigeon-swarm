// SPDX-License-Identifier: AGPL-3.0-only
//! "I already have an account": the two ways to bring an account to this
//! device. Neither is built yet; each row says so and does nothing.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, NotBuilt};
use crate::text::Message;
use crate::text::common::words as common;
use crate::text::first_run::existing as key;

/// The id of the marker of "Link with another device".
const LINK_MARKER: &str = "existing-link-marker";
/// The id of the marker of "Restore with your recovery seed".
const RESTORE_MARKER: &str = "existing-restore-marker";

/// One way in: a row that is the submit button of the form of `control`. The
/// way is not built, so the row is announced as unavailable and described by
/// the marker under it.
#[component]
pub(crate) fn ChoiceRow(
    control: Control,
    icon: IconName,
    title: Message,
    text: Message,
    part: NotBuilt,
    marker: &'static str,
) -> Element {
    rsx! {
        div { class: "unbuilt",
            button {
                r#type: "submit",
                class: "choice-row",
                form: control.form(),
                "aria-disabled": "true",
                "aria-describedby": marker,
                Icon { name: icon, size: IconSize::Px22 }
                span { class: "choice-words",
                    span { class: "choice-title", "{title}" }
                    span { class: "choice-text", "{text}" }
                }
                Icon { name: IconName::Chevron, size: IconSize::Px16 }
            }
            Unbuilt { part, anchor: marker }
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
                part: strings::LINK_DEVICE,
                marker: LINK_MARKER,
            }
            // Not built yet: restore the account from its recovery seed.
            ChoiceRow {
                control: Control::ExistingRestore,
                icon: IconName::Key,
                title: words.plain(key::RESTORE_TITLE),
                text: words.plain(key::RESTORE_TEXT),
                part: strings::RESTORE_FROM_SEED,
                marker: RESTORE_MARKER,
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
