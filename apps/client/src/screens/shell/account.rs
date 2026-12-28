// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the own profile, the own username with the
//! state of its publication, the own contact card, and the account number.
//!
//! The profile is changed in the form of this page (`profile`), and the
//! username on a page of its own (`username`); the account number never
//! changes. The username is text a person chose and is drawn as a text node in
//! its own isolate. The account number is read for a screen reader character by
//! character, only when the box has the focus, with the one spelling function
//! of the client; it is no live region.

use dioxus::prelude::*;

use super::Fixed;
use super::card_column::ContactCard;
use super::handlers::ShellControl;
use super::profile::{EditView, ProfileHeader, form_open};
use super::username::{HeldName, UsernameChip};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::code_box::{CodeBox, Help};
use crate::components::note::NoticeBox;
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::model::shell::ProfilePage;
use crate::model::shell::account::OwnUsername;
use crate::model::shell::strings::profile::not_confirmed;
use crate::model::shell::strings::username::username_chip;
use crate::port::first_run::AccountNumber;
use crate::text::UserText;
use crate::text::first_run::ready as number_key;
use crate::text::profile::page as profile_key;
use crate::text::shell::{account as key, home};
use crate::text::spoken::SpokenWords;

/// The page: the own profile, the own username and the contact card, the two ways
/// for another person to add this one, then the account number; or the form that
/// edits the profile.
#[component]
pub fn AccountView(
    number: Option<AccountNumber>,
    username: OwnUsername,
    profile: ProfilePage,
) -> Element {
    if form_open(&profile) {
        return rsx! {
            EditView { profile, username }
        };
    }
    let news = not_confirmed(&profile.read);
    rsx! {
        ProfileHeader { read: profile.read }
        if let Some(notice) = news {
            NoticeBox { notice }
        }
        UsernameCard { username }
        section { class: "settings-card", ContactCard {} }
        NumberCard { number }
    }
}

/// The own username, who can find the person by it, and the way to change it.
/// Nothing is drawn while the account is not open: nothing is known of a
/// username then.
#[component]
fn UsernameCard(username: OwnUsername) -> Element {
    let words = texts();
    let Some(chip) = username_chip(&username) else {
        return rsx! {};
    };
    let held = match username {
        OwnUsername::Named(held) => Some(held),
        OwnUsername::Unknown | OwnUsername::NotPublished => None,
    };
    let (control, label) = if held.is_some() {
        (ShellControl::ChangeUsername, profile_key::USERNAME_CHANGE)
    } else {
        (ShellControl::PublishUsername, home::PUBLISH_USERNAME)
    };
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::HANDLE_LABEL)}" }
            if let Some(held) = held {
                HeldName { held }
            }
            div { class: "account-handle", UsernameChip { chip } }
            div { class: "actions",
                ActionButton {
                    form: control.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(label),
                    small: true,
                }
            }
            Fixed { control }
        }
    }
}

/// The account number in the code box of the first run, or the line that says
/// the number is not available.
#[component]
fn NumberCard(number: Option<AccountNumber>) -> Element {
    let words = texts();
    let Some(number) = number else {
        return rsx! {
            section { class: "settings-card",
                p { class: "settings-card-text", "{words.plain(key::NUMBER_MISSING)}" }
            }
        };
    };
    let spoken_words = SpokenWords::of(&words);
    rsx! {
        section { class: "settings-card",
            CodeBox {
                label: words.plain(number_key::NUMBER_LABEL),
                value: UserText::new(number.text().to_owned()),
                spoken: UserText::new(spoken(number.text(), &spoken_words)),
                spoken_lang: spoken_words.language().tag(),
                help: Help::Words(words.plain(number_key::NUMBER_HELP)),
            }
        }
    }
}
