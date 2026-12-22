// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the account number the shell holds, the
//! own username with its state of publication, and the words of the chips of
//! the Account and Devices pages.

use super::conversation::listed;
use super::{moved, user};
use crate::model::first_run::strings::Tone;
use crate::model::shell::account::{OwnUsername, own_username};
use crate::model::shell::strings::account::{
    devices_fault, protection_chip, state_chip, username_chip,
};
use crate::model::shell::strings::{CLOSED, nodes::Chip};
use crate::model::shell::{Page, Shell, ShellEffect, UserEvent};
use crate::port::chat::{Findable, Me};
use crate::port::devices::{DeviceState, DevicesFault};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::me;
use crate::port::first_run::Tier;
use crate::test_probes::english;
use crate::text::{Key, NoArgs};

/// The English of a message with no name.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// The person of the tests, whose username is published as `findable` says.
fn me_found(findable: Findable) -> Me {
    Me {
        findable,
        ..me("Sam Rivera", "sam")
    }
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
    let before = shell.next_op;
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.next_op, before);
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
        findable: Findable::NotPublished,
        ..me("Sam Rivera", "sam")
    };
    assert_eq!(own_username(Some(&person)), OwnUsername::NotPublished);
}

#[test]
fn a_username_comes_with_who_can_find_the_person_by_it() {
    for findable in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        assert_eq!(
            own_username(Some(&me_found(findable))),
            OwnUsername::Named {
                name: "sam".to_owned(),
                findable,
            }
        );
    }
}

#[test]
fn each_state_of_the_username_has_its_own_chip_words() {
    let named = |findable| OwnUsername::Named {
        name: "sam".to_owned(),
        findable,
    };
    let said: Vec<Option<(Chip, String)>> = [
        OwnUsername::Unknown,
        OwnUsername::NotPublished,
        named(Findable::NotPublished),
        named(Findable::FullUsernameOnly),
        named(Findable::ByName),
    ]
    .iter()
    .map(|username| username_chip(username).map(|(tone, key)| (tone, say(key))))
    .collect();
    assert_eq!(
        said,
        [
            None,
            Some((Chip::Bad, "No username published".to_owned())),
            Some((Chip::Bad, "Not published".to_owned())),
            Some((
                Chip::Quiet,
                "Only people with your full username can find you".to_owned()
            )),
            Some((Chip::Good, "Anyone can find you by this name".to_owned())),
        ]
    );
}

#[test]
fn only_a_device_that_is_not_active_has_a_state_chip() {
    assert_eq!(state_chip(DeviceState::Active), None);
    let said = |state| state_chip(state).map(|(tone, key)| (tone, say(key)));
    assert_eq!(
        said(DeviceState::Standby),
        Some((Chip::Quiet, "Standby".to_owned()))
    );
    assert_eq!(
        said(DeviceState::Revoked),
        Some((Chip::Bad, "Revoked".to_owned()))
    );
    assert_eq!(
        said(DeviceState::Removed),
        Some((Chip::Bad, "Removed".to_owned()))
    );
}

#[test]
fn the_protection_chip_uses_the_words_of_the_first_run() {
    let said = |tier| {
        let (tone, key) = protection_chip(tier);
        (tone, say(key))
    };
    assert_eq!(
        said(Tier::Hardware),
        (Chip::Good, "Hardware key and password".to_owned())
    );
    assert_eq!(
        said(Tier::SystemLogin),
        (Chip::Quiet, "System login".to_owned())
    );
    assert_eq!(
        said(Tier::PasswordOnly),
        (Chip::Quiet, "Password only".to_owned())
    );
    assert_eq!(
        said(Tier::Unrecognised),
        (Chip::Quiet, "Not known".to_owned())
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
