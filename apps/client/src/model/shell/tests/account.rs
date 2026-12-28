// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the account number the shell holds, the
//! own username with its state of publication, and the words of the chips of
//! the Account and Devices pages.

use super::conversation::listed;
use super::{moved, user};
use crate::model::first_run::strings::Tone;
use crate::model::shell::account::{OwnUsername, own_username};
use crate::model::shell::strings::CLOSED;
use crate::model::shell::strings::account::{devices_fault, protection_chip, state_chip};
use crate::model::shell::strings::username::{held_chip, username_chip};
use crate::model::shell::{Page, Shell, ShellEffect, UserEvent};
use crate::port::chat::{Findable, Me};
use crate::port::devices::{DeviceState, DevicesFault};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::{me, own_name};
use crate::port::first_run::Tier;
use crate::test_probes::english;
use crate::text::look::ChipTone;
use crate::text::{Key, NoArgs};

/// The English of a message with no name.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

#[test]
fn the_shell_holds_the_number_the_first_run_gave_it() {
    let number = account_number("4HTD 9P2K XW6M R3QA");
    let shell = Shell::new().with_account_number(Some(number.clone()));
    assert_eq!(shell.account_number, Some(number));
    assert_eq!(Shell::new().account_number, None);
}

#[test]
fn the_number_stays_when_the_settings_open_and_the_account_page_is_chosen() {
    let number = account_number("4HTD 9P2K XW6M R3QA");
    let mut shell = listed().with_account_number(Some(number.clone()));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    assert!(matches!(effect, ShellEffect::LoadProfile { .. }));
    assert_eq!(shell.account_number, Some(number));
    assert_eq!(
        shell.settings.map(|settings| settings.page),
        Some(Page::Account)
    );
}

#[test]
fn no_person_read_yet_is_an_unknown_username() {
    assert_eq!(own_username(None), OwnUsername::Unknown);
}

#[test]
fn a_person_with_no_username_has_none_published() {
    let person = Me {
        username: None,
        ..me("Sam Rivera", "sam")
    };
    assert_eq!(own_username(Some(&person)), OwnUsername::NotPublished);
}

#[test]
fn a_username_comes_as_the_library_holds_it() {
    for findable in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        let held = own_name("sam", findable);
        let person = Me {
            username: Some(held.clone()),
            ..me("Sam Rivera", "sam")
        };
        assert_eq!(own_username(Some(&person)), OwnUsername::Named(held));
    }
}

#[test]
fn a_username_that_is_not_known_has_no_chip() {
    assert_eq!(username_chip(&OwnUsername::Unknown), None);
    assert_eq!(
        username_chip(&OwnUsername::NotPublished),
        Some(held_chip(None))
    );
    let held = own_name("sam", Findable::ByName);
    assert_eq!(
        username_chip(&OwnUsername::Named(held.clone())),
        Some(held_chip(Some(&held)))
    );
}

#[test]
fn only_a_device_that_is_not_active_has_a_state_chip() {
    assert_eq!(state_chip(DeviceState::Active), None);
    let said = |state| state_chip(state).map(|(tone, key)| (tone, say(key)));
    assert_eq!(
        said(DeviceState::Standby),
        Some((ChipTone::Quiet, "Standby".to_owned()))
    );
    assert_eq!(
        said(DeviceState::Revoked),
        Some((ChipTone::Warn, "Revoked".to_owned()))
    );
    assert_eq!(
        said(DeviceState::Removed),
        Some((ChipTone::Warn, "Removed".to_owned()))
    );
}

#[test]
fn the_protection_chip_uses_the_words_and_the_tone_of_the_first_run() {
    let said = |tier| {
        let (tone, key) = protection_chip(tier);
        (tone, say(key))
    };
    assert_eq!(
        said(Tier::Hardware),
        (ChipTone::Good, "Hardware key and password".to_owned())
    );
    assert_eq!(
        said(Tier::SystemLogin),
        (ChipTone::Quiet, "System login".to_owned())
    );
    assert_eq!(
        said(Tier::PasswordOnly),
        (ChipTone::Warn, "Password only".to_owned())
    );
    assert_eq!(
        said(Tier::Unrecognised),
        (ChipTone::Warn, "Not known".to_owned())
    );
}

#[test]
fn a_read_that_failed_is_told_in_a_notice_that_says_what_to_do() {
    let store = devices_fault(DevicesFault::Store);
    assert_eq!(say(store.title), "Your devices could not be read");
    assert!(say(store.text).contains("Try again"));
    let other = devices_fault(DevicesFault::Unclassified);
    assert_eq!(say(other.title), "Your devices could not be read");
    assert_eq!(say(other.text), "Try again.");
    assert_eq!(store.tone, Tone::Danger);
    assert_eq!(other.tone, Tone::Danger);
}

#[test]
fn a_closed_account_is_the_closed_notice_of_the_shell() {
    assert_eq!(devices_fault(DevicesFault::Closed), CLOSED);
}
