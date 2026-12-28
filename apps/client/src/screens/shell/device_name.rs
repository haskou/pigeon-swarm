// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an own device on the Devices page: the part that says which
//! device is meant, the buttons of a row, and the dialog.
//!
//! - [`DeviceWho`] is the one way a device is said on the screen: the name that
//!   the person gave it never stands without the fingerprint and the chips, for
//!   two devices can have the same name and only the library knows which is
//!   which.
//! - A name is drawn as every text of a person ([`Untrusted`]), in two lines at
//!   most, and stands in no title, button, sentence or label. The buttons of a
//!   row are described by its fingerprint.
//! - A name goes at once, with no question. Its button is drawn anew while the
//!   call runs, so the page script gives the focus to the fingerprint.

use std::iter::once;

use dioxus::prelude::*;

use super::Desk;
use super::handlers::{
    DevicesPress, FieldForm, ShellControl, clear_device_name_form, device_name_form,
};
use super::name_dialog::{NameDialog, NameWords};
use super::parts::WHO_ID;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::use_return;
use crate::components::doing::Work;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::NoticeBox;
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::model::shell::devices::protection_of;
use crate::model::shell::strings::account::{protection_chip, state_chip};
use crate::model::shell::strings::device_name::{remove_fault, save_fault};
use crate::model::shell::{DeviceNamePress, DeviceNaming, DevicesPage};
use crate::port::devices::DeviceRow;
use crate::port::first_run::Tier;
use crate::text::UserText;
use crate::text::shell::{device_name as key, devices};
use crate::text::spoken::SpokenWords;

/// The name of `row` as it is drawn.
fn name_of(row: &DeviceRow) -> Option<UserText> {
    row.name
        .as_ref()
        .map(|name| UserText::new(name.as_text().to_owned()))
}

/// Which device `row` is: its name, when it has one, over its fingerprint, and
/// the chips of what the library knows of it. `id` is the id of the
/// fingerprint.
#[component]
pub fn DeviceWho(row: DeviceRow, tier: Option<Tier>, id: Option<String>) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let text = row.fingerprint.text();
    let said = spoken(&text.replace('-', " "), &spoken_words);
    let protection = protection_of(&row, tier).map(protection_chip);
    let state = state_chip(row.state);
    // An empty line of chips would take room of its own under a long name.
    let chips = row.this_device || protection.is_some() || state.is_some();
    rsx! {
        div { class: "device-head",
            div { class: "device-who",
                if let Some(name) = name_of(&row) {
                    p { class: "who-name two-lines", Untrusted { text: name } }
                    // A name can look like a fingerprint, so the true one says
                    // what it is. The fingerprint has the word in its label.
                    span { class: "who-label", "aria-hidden": "true",
                        "{words.plain(devices::FINGERPRINT)}"
                    }
                }
                span {
                    id,
                    class: "device-fingerprint",
                    tabindex: "0",
                    lang: spoken_words.language().tag(),
                    "aria-label": "{words.plain(devices::FINGERPRINT)}: {said}",
                    span { "aria-hidden": "true", "{text}" }
                }
            }
            if chips {
                div { class: "device-chips",
                    if row.this_device {
                        Chip { kind: ChipKind::Info, label: words.plain(devices::THIS_DEVICE) }
                    }
                    if let Some((tone, label)) = protection {
                        Chip { kind: ChipKind::of(tone), label: words.plain(label) }
                    }
                    if let Some((tone, label)) = state {
                        Chip { kind: ChipKind::of(tone), label: words.plain(label) }
                    }
                }
            }
        }
    }
}

/// The buttons that name the device of `row`, in the row `place` of the list,
/// and why its name was not removed. `described` is the id of its fingerprint.
/// `opened` says that the last dialog was the one of this row: its button takes
/// the focus back.
#[component]
pub fn NameActions(
    row: DeviceRow,
    place: usize,
    naming: DeviceNaming,
    described: String,
    opened: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let ask = DeviceNamePress::Ask(row.id);
    let clear = DeviceNamePress::Clear(row.id);
    let back = use_return(ShellControl::Devices(DevicesPress::Name(ask)).opener());
    let label = if row.name.is_some() {
        key::CHANGE
    } else {
        key::GIVE
    };
    let clearing = matches!(naming, DeviceNaming::Clearing { device, .. } if device == row.id);
    let refused = match naming {
        DeviceNaming::NotCleared { device, fault } if device == row.id => Some(fault),
        DeviceNaming::Idle
        | DeviceNaming::Asking { .. }
        | DeviceNaming::Saving { .. }
        | DeviceNaming::Clearing { .. }
        | DeviceNaming::NotCleared { .. } => None,
    };
    let press = move |event: FormEvent, press| {
        event.prevent_default();
        desk.press(ShellControl::Devices(DevicesPress::Name(press)));
    };
    rsx! {
        div { class: "device-actions",
            form {
                id: device_name_form(place),
                class: "action-form",
                onsubmit: move |event| press(event, ask),
                for key in once(back.key) {
                    Button {
                        key: "{key}",
                        kind: ButtonKind::Neutral,
                        label: words.plain(label),
                        described: described.clone(),
                        autofocus: opened && back.autofocus,
                    }
                }
            }
            if row.name.is_some() {
                form {
                    id: clear_device_name_form(place),
                    class: "action-form",
                    onsubmit: move |event| press(event, clear),
                    for clearing in once(clearing) {
                        Button {
                            key: "{clearing}",
                            kind: ButtonKind::Ghost,
                            label: words.plain(key::REMOVE),
                            described: described.clone(),
                            busy: clearing,
                            focus_after: described.clone(),
                        }
                    }
                }
            }
        }
        if let Some(fault) = refused {
            // It can be under the edge of a low window, so the page shows it.
            div { class: "asked-again",
                NoticeBox { notice: remove_fault(fault) }
            }
        }
    }
}

/// The dialog of the name of a device in the state `naming`, over the page
/// `devices`. A device that the page does not list has no dialog.
#[component]
pub fn DeviceNameDialog(devices: DevicesPage, naming: DeviceNaming, tier: Option<Tier>) -> Element {
    let (fault, busy) = match naming {
        DeviceNaming::Asking { fault, .. } => (fault, false),
        DeviceNaming::Saving { .. } => (None, true),
        DeviceNaming::Idle | DeviceNaming::Clearing { .. } | DeviceNaming::NotCleared { .. } => {
            return rsx! {};
        }
    };
    let rows = match devices {
        DevicesPage::Loaded { rows, .. } => rows,
        DevicesPage::Closed | DevicesPage::Loading(_) | DevicesPage::Failed(_) => Vec::new(),
    };
    let Some(row) = rows.into_iter().find(|row| Some(row.id) == naming.dialog()) else {
        return rsx! {};
    };
    rsx! {
        NameDialog {
            words: NameWords { title: key::TITLE, field: key::FIELD, help: key::STAYS },
            form: FieldForm::DeviceName,
            cancel: ShellControl::Devices(DevicesPress::Name(DeviceNamePress::Cancel)),
            start: name_of(&row),
            refused: fault.map(save_fault),
            saving: busy.then_some(Work::SavingDeviceName),
            div { class: "who-box", id: WHO_ID,
                Icon { name: IconName::Device, size: IconSize::Px24 }
                div { class: "who-words",
                    DeviceWho { row, tier }
                }
            }
        }
    }
}
