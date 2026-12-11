// SPDX-License-Identifier: AGPL-3.0-only
//! The details of a contact in the main pane ("Contacts / contact details",
//! "/ contact keys changed"): the name, the verdict the account library
//! stores, the note of keys that changed, the comparison of the number, and
//! the actions on the contact.
//!
//! "Verified" shows only when the library stores it. The keys and devices of
//! a contact, renaming and deleting a contact have no call in the library
//! yet, and blocking is not built: each is a not-built marker. A contact held
//! by username also has a confirm row and a profile label that are markers:
//! its profile is not fetched.

use dioxus::prelude::*;

use super::Fixed;
use super::compare::Compare;
use super::handlers::ShellControl;
use super::parts::{FramedLine, NamedNote, chip_icon, chip_kind};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::chip::Chip;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::first_run::strings::NotBuilt;
use crate::model::shell::strings::chat::{HELD_CONFIRM, HELD_PROFILE};
use crate::model::shell::strings::trust::{
    BLOCK, DELETE, HELD_CONFIRM_ROW, HELD_PROFILE_LABEL, KEYS_DEVICES, NUMBER_LOADING, RENAME,
    SEND_MESSAGE, VERIFIED_DONE, compare_row, keys_changed, number_fault, verdict,
};
use crate::model::shell::strings::{
    BLOCK as BLOCK_PART, DELETE as DELETE_PART, Framed, KEYS_DEVICES as KEYS_DEVICES_PART,
    RENAME as RENAME_PART,
};
use crate::model::shell::{Check, Details, Number};
use crate::port::chat::{ContactLine, Trust};
use crate::screens::first_run::Unbuilt;

/// The details `details` of the contact `row`. `covered` when the add flow
/// lies over it: then only the head is drawn, so no form of the comparison is
/// on the page twice.
#[component]
pub fn DetailsView(details: Details, row: ContactLine, covered: bool) -> Element {
    let name = row.name.text().to_owned();
    let (tone, label) = verdict(row.trust);
    let held = row.is_held();
    rsx! {
        section { class: "details",
            header { class: "details-head",
                Avatar {
                    initial: initial_of(&name),
                    size: AvatarSize::Px40,
                    colour: UserColour::of(row.account.bytes()),
                }
                h2 { class: "details-name",
                    Untrusted { text: name.clone() }
                }
                Chip { kind: chip_kind(tone), label, icon: chip_icon(tone) }
            }
            if !covered {
                if let Some(notice) = keys_changed(row.trust) {
                    NamedNote { notice, name: name.clone() }
                }
                if held {
                    // Not built yet: the profile of a contact held by username.
                    p { class: "details-profile",
                        "{HELD_PROFILE_LABEL}"
                        Unbuilt { part: HELD_PROFILE }
                    }
                }
                Body { details, name, trust: row.trust, held }
            }
        }
    }
}

/// The part under the head: the comparison while it is open, else the rows.
#[component]
fn Body(details: Details, name: String, trust: Trust, held: bool) -> Element {
    match details.check {
        Check::Typing | Check::Checking | Check::Refused(_) => rsx! {
            match details.number {
                Number::Hidden | Number::Loading => rsx! {
                    p { class: "details-loading", "{NUMBER_LOADING}" }
                },
                Number::Failed(fault) => rsx! {
                    NamedNote { notice: number_fault(fault), name: name.clone() }
                },
                Number::Shown(_) => rsx! {},
            }
            Compare {
                name,
                number: match details.number {
                    Number::Shown(number) => Some(number),
                    Number::Hidden | Number::Loading | Number::Failed(_) => None,
                },
                check: details.check,
            }
        },
        Check::Idle | Check::Done => rsx! {
            if details.check == Check::Done && trust == Trust::Verified {
                p { class: "details-done",
                    FramedLine { framed: VERIFIED_DONE, name: name.clone() }
                }
            }
            Rows { name, trust, held }
        },
    }
}

/// The id of the marker of "Send a message" in the details.
/// The id of the marker of "Keys and devices".
const KEYS_DEVICES_MARKER: &str = "shell-keys-devices-marker";
/// The id of the marker of "Confirm" of a contact held by username.
const HELD_CONFIRM_MARKER: &str = "shell-held-confirm-marker";
/// The id of the marker of "Rename".
const RENAME_MARKER: &str = "shell-rename-marker";
/// The id of the marker of "Block".
const BLOCK_MARKER: &str = "shell-block-marker";
/// The id of the marker of "Delete".
const DELETE_MARKER: &str = "shell-delete-marker";

/// The rows of the actions on the contact `name`.
#[component]
fn Rows(name: String, trust: Trust, held: bool) -> Element {
    let (title, line) = compare_row(trust);
    rsx! {
        div { class: "details-rows",
            Row { control: ShellControl::Compare, title, line, name: name.clone() }
            if held {
                // Not built yet: confirm a contact held by username.
                MarkedRow {
                    control: ShellControl::HeldConfirm,
                    part: HELD_CONFIRM,
                    anchor: HELD_CONFIRM_MARKER,
                    title: HELD_CONFIRM_ROW,
                    name: name.clone(),
                }
            }
            // Not built yet: the keys and devices of a contact.
            MarkedRow {
                control: ShellControl::KeysDevices,
                part: KEYS_DEVICES_PART,
                anchor: KEYS_DEVICES_MARKER,
                title: KEYS_DEVICES,
                name: name.clone(),
            }
            Row {
                control: ShellControl::SendMessage,
                title: Framed::plain(SEND_MESSAGE),
                name: name.clone(),
            }
            // Not built yet: rename a contact; the account library has no call yet.
            MarkedRow {
                control: ShellControl::Rename,
                part: RENAME_PART,
                anchor: RENAME_MARKER,
                title: RENAME.0,
                line: RENAME.1,
                name: name.clone(),
            }
            // Not built yet: block a contact.
            MarkedRow {
                control: ShellControl::Block,
                part: BLOCK_PART,
                anchor: BLOCK_MARKER,
                title: BLOCK.0,
                line: BLOCK.1,
                name: name.clone(),
            }
            // Not built yet: delete a contact; the account library call is not built yet.
            MarkedRow {
                control: ShellControl::Delete,
                part: DELETE_PART,
                anchor: DELETE_MARKER,
                title: DELETE.0,
                line: DELETE.1,
                name,
            }
        }
        Fixed { control: ShellControl::Compare }
        Fixed { control: ShellControl::SendMessage }
        Fixed { control: ShellControl::KeysDevices }
        if held {
            Fixed { control: ShellControl::HeldConfirm }
        }
        Fixed { control: ShellControl::Rename }
        Fixed { control: ShellControl::Block }
        Fixed { control: ShellControl::Delete }
    }
}

/// A row that submits the form of `control`.
#[component]
fn Row(
    control: ShellControl,
    title: Framed,
    line: Option<&'static str>,
    name: String,
    #[props(default)] marker: Option<&'static str>,
) -> Element {
    let unavailable = marker.map(|_| "true");
    rsx! {
        button {
            r#type: "submit",
            class: "details-row",
            form: control.form(),
            "aria-disabled": unavailable,
            "aria-describedby": marker,
            span { class: "details-row-title",
                FramedLine { framed: title, name }
            }
            if let Some(line) = line {
                span { class: "details-row-line", "{line}" }
            }
        }
    }
}

/// A row of a part that is not built, with its marker.
#[component]
fn MarkedRow(
    control: ShellControl,
    part: NotBuilt,
    anchor: &'static str,
    title: Framed,
    #[props(default)] line: Option<&'static str>,
    name: String,
) -> Element {
    rsx! {
        Unbuilt { part, anchor }
        Row { control, title, line, name, marker: anchor }
    }
}
