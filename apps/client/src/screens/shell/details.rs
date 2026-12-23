// SPDX-License-Identifier: AGPL-3.0-only
//! The details of a contact in the main pane ("Contacts / contact details",
//! "/ contact keys changed"): the name, the verdict the account library
//! stores, the note of keys that changed, the comparison of the number, and
//! the actions on the contact.
//!
//! "Verified" shows only when the library stores it. The keys and devices of
//! a contact are not built, and neither is blocking: each is a not-built
//! marker. "Set alias" and "Delete" open their dialogs. A contact the user gave
//! a name shows that name in the head and, under it, the name the contact
//! chose. The fingerprint of every contact stands under the head. A contact
//! held by username also has a confirm row and a profile label that are
//! markers: its profile is not fetched.

use dioxus::prelude::*;

use super::Fixed;
use super::compare::Compare;
use super::handlers::ShellControl;
use super::parts::{Fingerprint, LineView, PersonNote, chip_icon, chip_kind};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::chip::Chip;
use crate::components::dialog::use_return;
use crate::components::texts::texts;
use crate::components::untrusted::{Untrusted, Written};
use crate::components::user_colour::UserColour;
use crate::model::first_run::strings::NotBuilt;
use crate::model::shell::strings::RECEIVED_PICTURE;
use crate::model::shell::strings::alias::remove_fault;
use crate::model::shell::strings::chat::{HELD_CONFIRM, HELD_PROFILE};
use crate::model::shell::strings::profile::read_fault;
use crate::model::shell::strings::trust::{compare_row, keys_changed, number_fault, verdict};
use crate::model::shell::strings::{BLOCK as BLOCK_PART, KEYS_DEVICES as KEYS_DEVICES_PART, Line};
use crate::model::shell::{Check, ContactProfile, Details, Number, Unalias};
use crate::port::chat::{AccountHex, ContactLine, ContactName, Trust};
use crate::port::profile::PictureState;
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::history::erase;
use crate::text::profile::page as profile_key;
use crate::text::shell::alias;
use crate::text::shell::trust as key;
use crate::text::{Key, Named, NoArgs, UserText};

/// The details `details` of the contact `row`. `covered` when the add flow
/// lies over it: then only the head is drawn, so no form of the comparison is
/// on the page twice. `own` is the own name as the contact sees it.
#[component]
pub fn DetailsView(
    details: Details,
    row: ContactLine,
    covered: bool,
    unalias: Unalias,
    own: Option<UserText>,
) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let head = whole_name(&row.name, &row.hex);
    let known = row.chosen.as_ref().map(|known| whole_name(known, &row.hex));
    let chosen = row
        .chosen
        .as_ref()
        .map(|chosen| UserText::new(chosen.text().to_owned()));
    let refused = match unalias {
        Unalias::Refused { with, fault } if with == row.account => Some(remove_fault(fault)),
        Unalias::Idle | Unalias::Running { .. } | Unalias::Refused { .. } => None,
    };
    let words = texts();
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
                    Untrusted { text: head }
                }
                Chip { kind: chip_kind(tone), label: words.plain(label), icon: chip_icon(tone) }
            }
            if !covered {
                Fingerprint { hex: row.hex.digits().to_owned() }
                if let Some(known) = known {
                    p { class: "details-done",
                        LineView { line: Line::Named(alias::CHOSEN_LINE), name: known }
                    }
                }
                if let Some(notice) = refused {
                    NoticeBox { notice }
                }
                if let Some(notice) = keys_changed(row.trust) {
                    PersonNote { notice, name: name.clone() }
                }
                if held {
                    // Not built yet: the profile of a contact held by username.
                    p { class: "details-profile",
                        "{words.plain(key::HELD_PROFILE_LABEL)}"
                        Unbuilt { part: HELD_PROFILE }
                    }
                }
                ProfileCard { profile: details.profile.clone() }
                Body { details, name, own, chosen, trust: row.trust, held }
            }
        }
    }
}

/// `name` as the details write it: the whole id `hex` in the place of a name
/// nobody chose. This page is the one place that shows the whole id.
fn whole_name(name: &ContactName, hex: &AccountHex) -> UserText {
    let text = if name.is_named() {
        name.text()
    } else {
        hex.digits()
    };
    UserText::new(text.to_owned())
}

/// The profile of the contact, as the account library verified it: the bio as
/// text, and a marker when the profile holds a picture, which the client never
/// draws. Nothing while it is read, or when the library holds none.
#[component]
fn ProfileCard(profile: ContactProfile) -> Element {
    match profile {
        ContactProfile::NotAsked | ContactProfile::None => rsx! {},
        ContactProfile::Loading(_) => rsx! {
            p { class: "details-loading", "{texts().plain(profile_key::LOADING)}" }
        },
        ContactProfile::Failed(fault) => rsx! {
            NoticeBox { notice: read_fault(fault) }
        },
        ContactProfile::Held(view) => {
            let picture = matches!(view.avatar, PictureState::Present)
                || matches!(view.banner, PictureState::Present);
            rsx! {
                if !view.bio.is_empty() {
                    Written { text: UserText::new(view.bio.text().to_owned()) }
                }
                if picture {
                    // Not built yet: show the picture of a profile.
                    Unbuilt { part: RECEIVED_PICTURE }
                }
            }
        }
    }
}

/// The part under the head: the comparison while it is open, else the rows.
#[component]
fn Body(
    details: Details,
    name: UserText,
    own: Option<UserText>,
    chosen: Option<UserText>,
    trust: Trust,
    held: bool,
) -> Element {
    match details.check {
        Check::Typing | Check::Checking(_) | Check::Refused(_) => rsx! {
            match details.number {
                Number::Hidden | Number::Loading(_) => rsx! {
                    p { class: "details-loading", "{texts().plain(key::NUMBER_LOADING)}" }
                },
                Number::Failed(fault) => rsx! {
                    PersonNote { notice: number_fault(fault), name: name.clone() }
                },
                Number::Shown(_) => rsx! {},
            }
            Compare {
                name,
                own,
                number: match details.number {
                    Number::Shown(number) => Some(number),
                    Number::Hidden | Number::Loading(_) | Number::Failed(_) => None,
                },
                check: details.check,
            }
        },
        Check::Idle | Check::Done => rsx! {
            if details.check == Check::Done && trust == Trust::Verified {
                p { class: "details-done",
                    LineView { line: Line::Named(key::VERIFIED_DONE), name: name.clone() }
                }
            }
            Rows { name, chosen, trust, held }
        },
    }
}

/// The id of the marker of "Keys and devices".
const KEYS_DEVICES_MARKER: &str = "shell-keys-devices-marker";
/// The id of the marker of "Confirm" of a contact held by username.
const HELD_CONFIRM_MARKER: &str = "shell-held-confirm-marker";
/// The id of the marker of "Block".
const BLOCK_MARKER: &str = "shell-block-marker";

/// The rows of the actions on the contact `name`.
#[component]
fn Rows(name: UserText, chosen: Option<UserText>, trust: Trust, held: bool) -> Element {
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
                    title: Line::Named(key::HELD_CONFIRM_ROW),
                    name: name.clone(),
                }
            }
            // Not built yet: the keys and devices of a contact.
            MarkedRow {
                control: ShellControl::KeysDevices,
                part: KEYS_DEVICES_PART,
                anchor: KEYS_DEVICES_MARKER,
                title: Line::Plain(key::KEYS_DEVICES),
                name: name.clone(),
            }
            Row {
                control: ShellControl::SendMessage,
                title: Line::Plain(key::SEND_MESSAGE),
                name: name.clone(),
            }
            Row {
                control: ShellControl::EraseThis,
                title: Line::Plain(erase::MENU_TITLE),
                line: erase::MENU_SUB,
                name: name.clone(),
            }
            Row {
                control: ShellControl::SetAlias,
                title: Line::Plain(alias::SET),
                line: alias::SET_LINE,
                name: name.clone(),
            }
            if let Some(chosen) = chosen.clone() {
                Row {
                    control: ShellControl::RemoveAlias,
                    title: Line::Plain(alias::REMOVE),
                    named_line: Some((alias::REMOVE_LINE, chosen)),
                    name: name.clone(),
                }
            }
            // Not built yet: block a contact.
            MarkedRow {
                control: ShellControl::Block,
                part: BLOCK_PART,
                anchor: BLOCK_MARKER,
                title: Line::Named(key::BLOCK),
                line: key::BLOCK_LINE,
                name: name.clone(),
            }
            Row {
                control: ShellControl::Delete,
                title: Line::Named(key::DELETE),
                line: key::DELETE_LINE,
                name,
            }
        }
        Fixed { control: ShellControl::Compare }
        Fixed { control: ShellControl::SendMessage }
        Fixed { control: ShellControl::EraseThis }
        Fixed { control: ShellControl::KeysDevices }
        if held {
            Fixed { control: ShellControl::HeldConfirm }
        }
        Fixed { control: ShellControl::SetAlias }
        if chosen.is_some() {
            Fixed { control: ShellControl::RemoveAlias }
        }
        Fixed { control: ShellControl::Block }
        Fixed { control: ShellControl::Delete }
    }
}

/// A row that submits the form of `control`.
#[component]
fn Row(
    control: ShellControl,
    title: Line,
    line: Option<Key<NoArgs>>,
    name: UserText,
    #[props(default)] named_line: Option<(Key<Named>, UserText)>,
    #[props(default)] marker: Option<&'static str>,
) -> Element {
    let unavailable = marker.map(|_| "true");
    let back = use_return(control.form());
    rsx! {
        for epoch in [back.key] {
            button {
                key: "{epoch}",
                r#type: "submit",
                class: "details-row",
                form: control.form(),
                autofocus: back.autofocus,
                "aria-disabled": unavailable,
                "aria-describedby": marker,
                span { class: "details-row-title",
                    LineView { line: title, name: name.clone() }
                }
                if let Some(line) = line {
                    span { class: "details-row-line", "{texts().plain(line)}" }
                }
                if let Some((line, named)) = named_line.clone() {
                    span { class: "details-row-line",
                        LineView { line: Line::Named(line), name: named }
                    }
                }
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
    title: Line,
    #[props(default)] line: Option<Key<NoArgs>>,
    name: UserText,
) -> Element {
    rsx! {
        Unbuilt { part, anchor }
        Row { control, title, line, name, marker: anchor }
    }
}
