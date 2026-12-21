// SPDX-License-Identifier: AGPL-3.0-only
//! The user menu of the user bar: "User settings" opens the settings page,
//! and "Lock Pigeon Swarm" locks the app and tells the app to go back to the
//! unlock screen.

use super::{Run, open_with_two, say};
use crate::model::first_run::LockNote;
use crate::model::shell::{Composer, Shell};
use crate::port::chat::MessageText;
use crate::port::doubles::chat::{ChatCall, contact};
use crate::screens::shell::handlers::ShellControl;
use crate::text::shell::side;

#[test]
fn the_menu_holds_user_settings_and_lock_in_the_user_bar() {
    let html = Run::at(open_with_two()).html();
    let menu = &html[html.find("id=\"user-menu\"").expect("the menu")..];
    assert!(
        menu.contains("form=\"shell-user-settings\""),
        "the settings row: {menu}"
    );
    assert!(menu.contains("form=\"shell-lock\""), "the lock row: {menu}");
    assert!(menu.contains(&say(side::USER_SETTINGS)), "{menu}");
    assert!(menu.contains(&say(side::USER_MENU_LOCK)), "{menu}");
    assert!(
        html.contains(&format!("aria-label=\"{}\"", say(side::USER_MENU_LABEL))),
        "{html}"
    );
}

#[test]
fn no_gear_button_is_left_beside_the_user_bar() {
    let html = Run::at(open_with_two()).html();
    assert!(
        !html.contains("icon-button\" form=\"shell-user-settings\""),
        "{html}"
    );
    assert_eq!(
        html.matches("form=\"shell-user-settings\"").count(),
        1,
        "{html}"
    );
}

#[test]
fn the_lock_row_asks_the_port_to_lock_and_tells_the_app_to_return_to_unlock() {
    let mut run = Run::at(open_with_two());
    assert!(run.press(ShellControl::Lock));
    assert_eq!(
        run.chat
            .calls()
            .iter()
            .filter(|call| **call == ChatCall::Lock)
            .count(),
        1
    );
    assert_eq!(
        *run.locked.borrow(),
        [LockNote {
            draft_dropped: false
        }]
    );
    // The shell is the one of a new window: nothing of the account stays.
    assert_eq!(run.model(), Shell::new());
}

#[test]
fn the_lock_row_says_that_a_draft_was_dropped_when_the_shell_held_one() {
    let mut start = open_with_two();
    start.composers.insert(
        contact(1, "Ada").account,
        Composer {
            refill: Some(MessageText::new("unsent".to_owned())),
            ..Composer::default()
        },
    );
    let mut run = Run::at(start);
    assert!(run.press(ShellControl::Lock));
    assert_eq!(
        *run.locked.borrow(),
        [LockNote {
            draft_dropped: true
        }]
    );
}

#[test]
fn the_user_settings_row_does_not_lock() {
    let mut run = Run::at(open_with_two());
    assert!(run.press(ShellControl::UserSettings));
    assert!(run.model().settings.is_some());
    assert!(run.locked.borrow().is_empty());
    assert!(!run.chat.calls().contains(&ChatCall::Lock));
}
