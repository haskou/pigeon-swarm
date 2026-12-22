// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the own username with the state of its
//! publication, and the account number.
//!
//! The page is read-only. The username is text a person chose and is drawn as
//! a text node in its own isolate. The account number is read for a screen
//! reader character by character, only when the box has the focus, with the
//! one spelling function of the client; it is no live region.

use dioxus::prelude::*;

use super::nodes::chip_kind;
use super::profile::{EditView, ProfileHeader, form_open};
use crate::components::chip::Chip;
use crate::components::code_box::CodeBox;
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::model::shell::ProfilePage;
use crate::model::shell::account::OwnUsername;
use crate::model::shell::strings::account::username_chip;
use crate::port::first_run::AccountNumber;
use crate::screens::first_run::ready::spoken;
use crate::text::UserText;
use crate::text::first_run::ready as number_key;
use crate::text::shell::account as key;
use crate::text::spoken::SpokenWords;

/// The page: the own profile, the own username, then the account number; or
/// the form that edits the profile.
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
    rsx! {
        ProfileHeader { read: profile.read }
        UsernameCard { username }
        NumberCard { number }
    }
}

/// The own username and who can find the person by it. Nothing is drawn while
/// the account is not open: nothing is known of a username then.
#[component]
fn UsernameCard(username: OwnUsername) -> Element {
    let words = texts();
    let Some((tone, label)) = username_chip(&username) else {
        return rsx! {};
    };
    let name = match username {
        OwnUsername::Named { name, .. } => Some(name),
        OwnUsername::Unknown | OwnUsername::NotPublished => None,
    };
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::HANDLE_LABEL)}" }
            div { class: "account-handle",
                if let Some(name) = name {
                    span { class: "account-name", Untrusted { text: UserText::new(name) } }
                }
                Chip { kind: chip_kind(tone), label: words.plain(label) }
            }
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
                help: words.plain(number_key::NUMBER_HELP),
            }
        }
    }
}
