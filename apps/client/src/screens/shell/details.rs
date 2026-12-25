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
//! chose. The account number of every contact stands under the head, also under
//! the whole id of a contact with no name. No row holds a name.

use dioxus::prelude::*;

use super::Fixed;
use super::compare::Compare;
use super::handlers::ShellControl;
use super::parts::{AccountLine, LabelledName, NotOfficialChip, SpokenAccount, chip_icon};
use super::requests::DoneLine;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::use_return;
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::components::untrusted::{Untrusted, Written};
use crate::components::user_colour::UserColour;
use crate::model::first_run::strings::NotBuilt;
use crate::model::shell::official::is_marked;
use crate::model::shell::strings::alias::remove_fault;
use crate::model::shell::strings::profile::read_fault;
use crate::model::shell::strings::trust::{
    HOLD_BAR, compare_row, keys_changed, number_fault, verdict,
};
use crate::model::shell::strings::{
    BLOCK as BLOCK_PART, KEYS_DEVICES as KEYS_DEVICES_PART, RECEIVED_PICTURE, SHARED_NAME,
};
use crate::model::shell::{Check, ContactProfile, Details, Number, Unalias};
use crate::port::chat::{AccountHex, ContactLine, ContactName, Trust};
use crate::port::profile::PictureState;
use crate::text::history::erase;
use crate::text::profile::page as profile_key;
use crate::text::shell::trust as key;
use crate::text::shell::{alias, delete};
use crate::text::{Key, NoArgs, UserText};

/// The details `details` of the contact `row`. `covered` when the add flow
/// lies over it: then only the head is drawn, so no form of the comparison is
/// on the page twice. `own` is the own name as the contact sees it; `paused`
/// says that a first send was refused for the changed keys, and `shared` that
/// another contact has a name like this one.
#[component]
pub fn DetailsView(
    details: Details,
    row: ContactLine,
    paused: bool,
    shared: bool,
    covered: bool,
    unalias: Unalias,
    own: Option<UserText>,
) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let head = whole_name(&row.name, &row.hex);
    let known = row.chosen.as_ref().map(|known| whole_name(known, &row.hex));
    let chosen_marked = row
        .chosen
        .as_ref()
        .is_some_and(|known| is_marked(Some(row.trust), known));
    let refused = match unalias {
        Unalias::Refused { with, fault } if with == row.account => Some(remove_fault(fault)),
        Unalias::Idle | Unalias::Running { .. } | Unalias::Refused { .. } => None,
    };
    let words = texts();
    let (tone, label) = verdict(row.trust);
    // A warning that the person can still write is false once a send was refused.
    let keys_notice = if paused {
        Some(HOLD_BAR)
    } else {
        keys_changed(row.trust)
    };
    rsx! {
        section { class: "details",
            header { class: "details-head",
                Avatar {
                    initial: initial_of(&name),
                    size: AvatarSize::Px40,
                    colour: UserColour::of(row.account.bytes()),
                }
                if !covered {
                    SpokenAccount { number: row.number.clone() }
                }
                h2 { class: "details-name",
                    Untrusted { text: head }
                }
                Chip { kind: ChipKind::of(tone), label: words.plain(label), icon: chip_icon(tone) }
                if is_marked(Some(row.trust), &row.name) {
                    NotOfficialChip {}
                }
            }
            if !covered {
                AccountLine { number: row.number.clone() }
                if let Some(known) = known {
                    LabelledName { label: words.plain(alias::CHOSEN_LINE), name: known }
                    if chosen_marked {
                        NotOfficialChip {}
                    }
                }
                if shared {
                    NoticeBox { notice: SHARED_NAME }
                }
                if let Some(notice) = refused {
                    NoticeBox { notice }
                }
                if let Some(notice) = keys_notice {
                    NoticeBox { notice }
                }
                ProfileCard { profile: details.profile.clone() }
                Body { details, own, aliased: row.chosen.is_some(), trust: row.trust }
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
fn Body(details: Details, own: Option<UserText>, aliased: bool, trust: Trust) -> Element {
    match details.check {
        Check::Typing | Check::Checking(_) | Check::Refused(_) => rsx! {
            match details.number {
                Number::Hidden | Number::Loading(_) => rsx! {
                    p { class: "details-loading", "{texts().plain(key::NUMBER_LOADING)}" }
                },
                Number::Failed(fault) => rsx! {
                    NoticeBox { notice: number_fault(fault) }
                },
                Number::Shown(_) => rsx! {},
            }
            Compare {
                own,
                number: match details.number {
                    Number::Shown(number) => Some(number),
                    Number::Hidden | Number::Loading(_) | Number::Failed(_) => None,
                },
                check: details.check,
                takes_focus: true,
            }
        },
        Check::Idle | Check::Done => rsx! {
            if details.check == Check::Done && trust == Trust::Verified {
                p { class: "details-done", "{texts().plain(key::VERIFIED_DONE)}" }
            }
            if details.erased {
                DoneLine { line: texts().plain(erase::DELETED) }
            }
            Rows { aliased, trust }
        },
    }
}

/// The id of the marker of "Keys and devices".
const KEYS_DEVICES_MARKER: &str = "shell-keys-devices-marker";
/// The id of the marker of "Block".
const BLOCK_MARKER: &str = "shell-block-marker";

/// The rows of the actions on the contact; `aliased` when it has an alias.
#[component]
fn Rows(aliased: bool, trust: Trust) -> Element {
    let (title, line) = compare_row(trust);
    rsx! {
        div { class: "details-rows",
            Row { control: ShellControl::Compare, title, line }
            // Not built yet: the keys and devices of a contact.
            MarkedRow {
                control: ShellControl::KeysDevices,
                part: KEYS_DEVICES_PART,
                anchor: KEYS_DEVICES_MARKER,
                title: key::KEYS_DEVICES,
            }
            Row { control: ShellControl::SendMessage, title: key::SEND_MESSAGE }
            Row {
                control: ShellControl::EraseThis,
                title: erase::MENU_TITLE,
                line: erase::MENU_SUB,
            }
            Row { control: ShellControl::SetAlias, title: alias::SET, line: alias::SET_LINE }
            if aliased {
                Row {
                    control: ShellControl::RemoveAlias,
                    title: alias::REMOVE,
                    line: alias::REMOVE_LINE,
                }
            }
            // Not built yet: block a contact.
            MarkedRow {
                control: ShellControl::Block,
                part: BLOCK_PART,
                anchor: BLOCK_MARKER,
                title: key::BLOCK,
                line: key::BLOCK_LINE,
            }
            Row {
                control: ShellControl::Delete,
                title: delete::CONFIRM,
                line: key::DELETE_LINE,
            }
        }
        Fixed { control: ShellControl::Compare }
        Fixed { control: ShellControl::SendMessage }
        Fixed { control: ShellControl::EraseThis }
        Fixed { control: ShellControl::KeysDevices }
        Fixed { control: ShellControl::SetAlias }
        if aliased {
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
    title: Key<NoArgs>,
    line: Option<Key<NoArgs>>,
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
                span { class: "details-row-title", "{texts().plain(title)}" }
                if let Some(line) = line {
                    span { class: "details-row-line", "{texts().plain(line)}" }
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
    title: Key<NoArgs>,
    #[props(default)] line: Option<Key<NoArgs>>,
) -> Element {
    rsx! {
        Unbuilt { part, anchor }
        Row { control, title, line, marker: anchor }
    }
}
