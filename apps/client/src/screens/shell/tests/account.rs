// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the own username with the state of its
//! publication, and the account number, in each state; the menu that opens it;
//! and the notice of the development build that the settings keep showing.

use super::history::{loaded, settings_page, space};
use super::{Run, changed, open_with_two, say};
use crate::model::shell::{KeepPage, Page, Shell};
use crate::port::chat::{Findable, Me};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::{ChatCall, me, own_name};
use crate::screens::shell::handlers::ShellControl;
use crate::test_probes::assert_name_shows_text;
use crate::text::shell::account as key;

/// The number of the tests, as the first run gives it.
const NUMBER: &str = "4HTD 9P2K XW6M R3QA";

/// The shell on the Account page, for the person `person`, with the number
/// `number`.
fn account_page(person: Option<Me>, number: Option<&str>) -> Shell {
    let settings = KeepPage {
        page: Page::Account,
        ..loaded(space(40, None))
    };
    changed(settings_page(settings), |shell| {
        shell.me = person;
        shell.account_number = number.map(account_number);
    })
}

/// The person of the tests with the username `username`, found as `findable`
/// says.
fn found_as(username: &str, findable: Findable) -> Me {
    Me {
        username: Some(own_name(username, findable)),
        ..me("Sam Rivera", "sam")
    }
}

/// The html of the Account page for `person`, with the number of the tests.
fn html_of(person: Me) -> String {
    Run::at(account_page(Some(person), Some(NUMBER))).html()
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let by_name = found_as("sam", Findable::ByName);
    vec![
        (
            "account by name".to_owned(),
            account_page(Some(by_name.clone()), Some(NUMBER)),
        ),
        (
            "account full username only".to_owned(),
            account_page(
                Some(found_as("sam", Findable::FullUsernameOnly)),
                Some(NUMBER),
            ),
        ),
        (
            "account withdrawn".to_owned(),
            account_page(Some(found_as("sam", Findable::NotPublished)), Some(NUMBER)),
        ),
        (
            "account no username".to_owned(),
            account_page(
                Some(Me {
                    username: None,
                    ..by_name.clone()
                }),
                Some(NUMBER),
            ),
        ),
        (
            "account no number".to_owned(),
            account_page(Some(by_name), None),
        ),
        ("account not open".to_owned(), account_page(None, None)),
    ]
}

#[test]
fn the_page_shows_the_number_in_the_code_box_with_the_words_of_the_first_run() {
    let html = html_of(found_as("sam", Findable::ByName));
    assert!(html.contains("My account"), "{html}");
    assert!(html.contains("class=\"code-box\""), "{html}");
    assert!(html.contains("Your account number"), "{html}");
    assert!(html.contains(NUMBER), "{html}");
    assert!(
        html.contains("Write this number on the same paper as your seed."),
        "{html}"
    );
}

#[test]
fn the_number_is_read_by_a_screen_reader_one_character_at_a_time_and_on_focus_only() {
    let html = html_of(found_as("sam", Findable::ByName));
    // The same spelling as the first run: the characters of each group, one by
    // one, with a pause between the groups.
    assert!(
        html.contains(
            "aria-label=\"four, H, T, D; nine, P, two, K; X, W, six, M; R, three, Q, A\""
        ),
        "{html}"
    );
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(!html.contains("aria-live"), "{html}");
}

#[test]
fn a_number_the_first_run_did_not_keep_is_said_and_never_left_blank() {
    // The username is withdrawn, so its own box is not on the page.
    let person = found_as("sam", Findable::NotPublished);
    let html = Run::at(account_page(Some(person), None)).html();
    assert!(
        html.contains("Your account number is not available right now."),
        "{html}"
    );
    assert!(!html.contains("class=\"code-box\""), "{html}");
}

#[test]
fn the_username_has_one_chip_for_each_way_it_can_be_found() {
    let by_name = html_of(found_as("sam", Findable::ByName));
    assert!(
        by_name.contains("<bdi>sam#7K2M-91QF-H3TD-X8RB</bdi>"),
        "{by_name}"
    );
    assert!(
        by_name.contains("Anyone can find you by this name"),
        "{by_name}"
    );
    let full = html_of(found_as("sam", Findable::FullUsernameOnly));
    assert!(
        full.contains("Only people with your full username can find you"),
        "{full}"
    );
    let withdrawn = html_of(found_as("sam", Findable::NotPublished));
    assert!(withdrawn.contains("<bdi>sam</bdi>"), "{withdrawn}");
    assert!(withdrawn.contains(">Not published<"), "{withdrawn}");
}

#[test]
fn a_person_with_no_username_sees_that_none_is_published_and_no_name() {
    let person = Me {
        username: None,
        ..me("Sam Rivera", "sam")
    };
    let html = html_of(person);
    assert!(html.contains("No username published"), "{html}");
    assert!(!html.contains("account-name"), "{html}");
}

#[test]
fn nothing_is_said_of_a_username_while_the_account_is_not_open() {
    let html = Run::at(account_page(None, Some(NUMBER))).html();
    assert!(!html.contains("Username"), "{html}");
    assert!(html.contains(NUMBER), "{html}");
}

#[test]
fn a_username_with_markup_is_shown_as_text_in_its_isolate() {
    assert_name_shows_text(|text| html_of(found_as(text, Findable::ByName)));
    assert_name_shows_text(|text| html_of(found_as(text, Findable::NotPublished)));
}

#[test]
fn the_account_page_reads_only_the_profile_from_the_port() {
    let mut run = Run::at(settings_page(loaded(space(40, None))));
    assert!(run.press(ShellControl::PageAccount));
    assert_eq!(run.model().settings.expect("open").page, Page::Account);
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnProfile]
    );
}

#[test]
fn the_menu_opens_the_settings_from_the_user_panel_to_each_new_page() {
    // The user panel opens the settings over the whole shell; the two items of
    // the menu that were markers reach their pages.
    let mut run = Run::at(open_with_two());
    assert!(run.press(ShellControl::UserSettings));
    let html = run.html();
    let account = html.find(">My account<").expect("account item");
    let devices = html.find(">Devices<").expect("devices item");
    let security = html.find(">Security and recovery<").expect("security item");
    assert!(account < devices && devices < security, "{html}");
    assert!(run.press(ShellControl::PageAccount));
    assert_eq!(run.model().settings.expect("open").page, Page::Account);
    assert!(run.html().contains(&say(key::HANDLE_LABEL)));
    assert!(run.press(ShellControl::PageDevices));
    assert_eq!(run.model().settings.expect("open").page, Page::Devices);
}

#[test]
fn the_page_marks_the_development_build_as_the_whole_shell_does() {
    let html = Run::at(account_page(
        Some(found_as("sam", Findable::ByName)),
        Some(NUMBER),
    ))
    .html();
    assert!(html.contains("class=\"dev-notice\""), "{html}");
    assert!(
        html.contains("<span>Development build, test accounts only</span>"),
        "{html}"
    );
}
