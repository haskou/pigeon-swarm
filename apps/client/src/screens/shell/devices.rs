// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices of the own account, each with
//! the short fingerprint of its key.
//!
//! The page is read-only. A row is the fingerprint, a chip that marks this
//! device and shows how it is protected, a chip for a device that is not
//! active, and what the row offers about removing it (`RemoveOffer`): a marker
//! where nothing happens, the line that this app cannot remove it yet on the row
//! of this device, or nothing for a device that is out of the account. The
//! library gives a device no name, no date and no time of use, so a row has
//! none. The fingerprint is read for a screen reader character by character,
//! only when the row has the focus; it is no live region.
//!
//! While the removal of a device is not finished, one plain text above the list
//! says why, on this page only. It has no time, no count, no mark and no
//! button, and it is no live region.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::IconName;
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::model::shell::DevicesPage;
use crate::model::shell::devices::{RemoveOffer, protection_of, remove_offer};
use crate::model::shell::strings::account::{
    devices_fault, protection_chip, removal_wait, state_chip,
};
use crate::model::shell::strings::{LINK_DEVICE, REMOVE_DEVICE};
use crate::port::devices::DeviceRow;
use crate::port::first_run::Tier;
use crate::text::common::words as common;
use crate::text::shell::devices as key;
use crate::text::spoken::SpokenWords;

/// The id of the marker of "Link a device".
const LINK_MARKER: &str = "shell-devices-link-marker";

/// The id of the marker of "Remove" in the row `place` of the list.
fn remove_marker(place: usize) -> String {
    format!("shell-devices-remove-marker-{place}")
}

/// The page, in the state `devices`, on a device protected at `tier`.
#[component]
pub fn DevicesView(devices: DevicesPage, tier: Option<Tier>) -> Element {
    let words = texts();
    let removal = match &devices {
        DevicesPage::Loaded { removal, .. } => *removal,
        DevicesPage::Closed | DevicesPage::Loading(_) | DevicesPage::Failed(_) => None,
    };
    rsx! {
        p { class: "settings-card-text", "{words.plain(key::INTRO)}" }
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
        if let Some(wait) = removal {
            p { class: "settings-card-text", "{words.plain(removal_wait(wait))}" }
        }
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
            DevicesPage::Loaded { rows, .. } if rows.is_empty() => rsx! {
                p { class: "settings-card-text", "{words.plain(key::EMPTY)}" }
            },
            DevicesPage::Loaded { rows, .. } => rsx! {
                section { class: "settings-card",
                    ul { class: "device-list",
                        for (place, row) in rows.into_iter().enumerate() {
                            DeviceItem { row, place, tier }
                        }
                    }
                }
                Fixed { control: ShellControl::RemoveDevice }
            },
        }
    }
}

/// One device, in the row `place` of the list: its fingerprint, its chips and
/// what can be done with it.
#[component]
fn DeviceItem(row: DeviceRow, place: usize, tier: Option<Tier>) -> Element {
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
                        Chip { kind: ChipKind::of(tone), label: words.plain(label) }
                    }
                    if let Some((tone, label)) = state {
                        Chip { kind: ChipKind::of(tone), label: words.plain(label) }
                    }
                }
            }
            match remove_offer(&row) {
                RemoveOffer::Remove => rsx! {
                    div { class: "device-actions",
                        // Not built yet: remove a device.
                        Unbuilt { part: REMOVE_DEVICE, anchor: remove_marker(place) }
                        ActionButton {
                            form: ShellControl::RemoveDevice.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(key::REMOVE),
                            marker: remove_marker(place),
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
