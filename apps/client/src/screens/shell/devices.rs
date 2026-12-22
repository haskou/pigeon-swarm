// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices of the own account, each with
//! the short fingerprint of its key.
//!
//! The page is read-only. A row is the fingerprint, a chip that marks this
//! device and shows how it is protected, a chip for a device that is not
//! active, and what the row offers about removing it (`RemoveOffer`): a marker
//! where nothing happens, the line that points to another device on the row of
//! this device, or nothing for a device that is out of the account. The
//! library gives a device no name, no date and no time of use, so a row has
//! none. The fingerprint is read for a screen reader character by character,
//! only when the row has the focus; it is no live region.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use super::nodes::chip_kind;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::IconName;
use crate::components::marker::MarkerKind;
use crate::components::texts::texts;
use crate::model::shell::DevicesPage;
use crate::model::shell::devices::{RemoveOffer, protection_of, remove_offer};
use crate::model::shell::strings::account::{devices_fault, protection_chip, state_chip};
use crate::model::shell::strings::{DEVICE_LINKED_NOTICE, LINK_DEVICE, REMOVE_DEVICE};
use crate::port::devices::DeviceRow;
use crate::port::first_run::Tier;
use crate::screens::first_run::ready::spoken;
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::common::words as common;
use crate::text::shell::devices as key;
use crate::text::spoken::SpokenWords;

/// The id of the marker of "Link a device".
const LINK_MARKER: &str = "shell-devices-link-marker";

/// The page, in the state `devices`, on a device protected at `tier`.
#[component]
pub fn DevicesView(devices: DevicesPage, tier: Option<Tier>) -> Element {
    let words = texts();
    rsx! {
        p { class: "settings-card-text", "{words.plain(key::INTRO)}" }
        // Not built yet: the notice that a new device was linked.
        Unbuilt { part: DEVICE_LINKED_NOTICE, kind: MarkerKind::Panel }
        div { class: "device-actions",
            // Not built yet: link a device.
            Unbuilt { part: LINK_DEVICE, anchor: LINK_MARKER }
            ActionButton {
                form: ShellControl::LinkDevice.form().unwrap_or_default(),
                kind: ButtonKind::Primary,
                label: words.plain(key::LINK),
                marker: LINK_MARKER,
                icon: IconName::Link,
            }
        }
        Fixed { control: ShellControl::LinkDevice }
        match devices {
            DevicesPage::Closed => rsx! {},
            DevicesPage::Loading(_) => rsx! {
                p { class: "meter-note", "{words.plain(key::LOADING)}" }
            },
            DevicesPage::Failed(fault) => rsx! {
                NoticeBox { notice: devices_fault(fault) }
                ActionButton {
                    form: ShellControl::DevicesRetry.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::TRY_AGAIN),
                }
                Fixed { control: ShellControl::DevicesRetry }
            },
            DevicesPage::Loaded(rows) if rows.is_empty() => rsx! {
                p { class: "settings-card-text", "{words.plain(key::EMPTY)}" }
            },
            DevicesPage::Loaded(rows) => rsx! {
                section { class: "settings-card",
                    ul { class: "device-list",
                        for row in rows {
                            DeviceItem { row, tier }
                        }
                    }
                }
                Fixed { control: ShellControl::RemoveDevice }
            },
        }
    }
}

/// One device: its fingerprint, its chips and what can be done with it.
#[component]
fn DeviceItem(row: DeviceRow, tier: Option<Tier>) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let text = row.fingerprint.text();
    let said = spoken(&text.replace('-', " "), &spoken_words);
    let protection = protection_of(&row, tier).map(protection_chip);
    let state = state_chip(row.state);
    rsx! {
        li { class: "device-row",
            div { class: "device-head",
                span {
                    class: "device-fingerprint",
                    tabindex: "0",
                    lang: spoken_words.language().tag(),
                    "aria-label": "{words.plain(key::FINGERPRINT)}: {said}",
                    span { "aria-hidden": "true", "{text}" }
                }
                div { class: "device-chips",
                    if row.this_device {
                        Chip { kind: ChipKind::Info, label: words.plain(key::THIS_DEVICE) }
                    }
                    if let Some((tone, label)) = protection {
                        Chip { kind: chip_kind(tone), label: words.plain(label) }
                    }
                    if let Some((tone, label)) = state {
                        Chip { kind: chip_kind(tone), label: words.plain(label) }
                    }
                }
            }
            match remove_offer(&row) {
                RemoveOffer::Remove => rsx! {
                    div { class: "device-actions",
                        // Not built yet: remove a device.
                        Unbuilt { part: REMOVE_DEVICE }
                        ActionButton {
                            form: ShellControl::RemoveDevice.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(key::REMOVE),
                        }
                    }
                },
                RemoveOffer::UseAnother => rsx! {
                    p { class: "device-note", "{words.plain(key::REMOVE_HERE)}" }
                },
                RemoveOffer::Nothing => rsx! {},
            }
        }
    }
}
