// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices of the own account, each with
//! the short fingerprint of its key and the name that the person gave it.
//!
//! The one thing that changes here is that name (`device_name`). A row is the
//! name, the fingerprint, a chip that marks this device and shows how it is
//! protected, a chip for a device that is not active, the buttons of the name,
//! and what the row offers about removing it (`RemoveOffer`): a marker where
//! nothing happens, the line that this app cannot remove it yet on the row of
//! this device, or nothing for a device that is out of the account. The library
//! gives a device no date and no time of use, so a row has none. The
//! fingerprint is read for a screen reader character by character,
//! only when the row has the focus; it is no live region.
//!
//! While the removal of a device is not finished, one plain text above the list
//! says why, on this page only. It has no time, no count, no mark and no
//! button, and it is no live region.

use dioxus::prelude::*;

use super::Fixed;
use super::device_name::{DeviceWho, NameActions};
use super::handlers::{DevicesPress, ShellControl};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::icon::IconName;
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::shell::devices::{RemoveOffer, remove_offer};
use crate::model::shell::strings::account::{devices_fault, removal_wait};
use crate::model::shell::strings::{LINK_DEVICE, REMOVE_DEVICE};
use crate::model::shell::{DeviceNaming, DevicesPage};
use crate::port::devices::DeviceRow;
use crate::port::first_run::Tier;
use crate::text::common::words as common;
use crate::text::shell::{device_name, devices as key};

/// The id of the marker of "Link a device".
const LINK_MARKER: &str = "shell-devices-link-marker";

/// The id of the marker of "Remove" in the row `place` of the list.
fn remove_marker(place: usize) -> String {
    format!("shell-devices-remove-marker-{place}")
}

/// The id of the fingerprint in the row `place` of the list.
fn fingerprint_id(place: usize) -> String {
    format!("shell-device-{place}")
}

/// The page, in the state `devices`, on a device protected at `tier`. `naming`
/// is where the change of a name is.
#[component]
pub fn DevicesView(devices: DevicesPage, naming: DeviceNaming, tier: Option<Tier>) -> Element {
    let words = texts();
    // Whose dialog was open last: only the button of that row gets the focus
    // back.
    let mut opened = use_hook(|| CopyValue::new(None));
    if let Some(device) = naming.dialog() {
        opened.set(Some(device));
    }
    let opened = *opened.peek();
    let removal = match &devices {
        DevicesPage::Loaded { removal, .. } => *removal,
        DevicesPage::Closed | DevicesPage::Loading(_) | DevicesPage::Failed(_) => None,
    };
    rsx! {
        p { class: "settings-card-text", "{words.plain(key::INTRO)}" }
        p { class: "settings-card-text", "{words.plain(device_name::STAYS)}" }
        div { class: "device-actions",
            // Not built yet: link a device.
            Unbuilt { part: LINK_DEVICE, anchor: LINK_MARKER }
            ActionButton {
                form: ShellControl::Devices(DevicesPress::Link).form().unwrap_or_default(),
                kind: ButtonKind::Primary,
                label: words.plain(key::LINK),
                marker: LINK_MARKER,
                icon: IconName::Link,
            }
        }
        Fixed { control: ShellControl::Devices(DevicesPress::Link) }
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
                    form: ShellControl::Devices(DevicesPress::Retry).form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::TRY_AGAIN),
                }
                Fixed { control: ShellControl::Devices(DevicesPress::Retry) }
            },
            DevicesPage::Loaded { rows, .. } if rows.is_empty() => rsx! {
                p { class: "settings-card-text", "{words.plain(key::EMPTY)}" }
            },
            DevicesPage::Loaded { rows, .. } => rsx! {
                section { class: "settings-card",
                    ul { class: "device-list",
                        for (place, row) in rows.into_iter().enumerate() {
                            DeviceItem { opened: opened == Some(row.id), row, place, naming, tier }
                        }
                    }
                }
                Fixed { control: ShellControl::Devices(DevicesPress::Remove) }
            },
        }
    }
}

/// One device, in the row `place` of the list: which one it is, its name and
/// what can be done with it. `opened` as in [`NameActions`].
#[component]
fn DeviceItem(
    row: DeviceRow,
    place: usize,
    naming: DeviceNaming,
    tier: Option<Tier>,
    opened: bool,
) -> Element {
    let words = texts();
    let id = fingerprint_id(place);
    rsx! {
        li { class: "device-row",
            DeviceWho { row: row.clone(), tier, id: id.clone() }
            NameActions { row: row.clone(), place, naming, described: id, opened }
            match remove_offer(&row) {
                RemoveOffer::Remove => rsx! {
                    div { class: "device-actions",
                        // Not built yet: remove a device.
                        Unbuilt { part: REMOVE_DEVICE, anchor: remove_marker(place) }
                        ActionButton {
                            form: ShellControl::Devices(DevicesPress::Remove).form().unwrap_or_default(),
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
