// SPDX-License-Identifier: AGPL-3.0-only
//! The user menu of the user bar: "User settings" opens the settings page,
//! and "Lock Pigeon Swarm" locks the app and tells the app to go back to the
//! unlock screen. The same words lock from a dialog that cannot be closed and
//! from the settings, where the user menu is behind an inert layer or gone.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dioxus::html::input_data::keyboard_types::Key;
use dioxus::prelude::*;

use super::dialogs::{after, confirming, each_step_inside};
use super::{Run, held, open_with_two, say};
use crate::model::first_run::LockNote;
use crate::model::shell::{Composer, Shell, ShellEvent, UserEvent};
use crate::port::chat::{ChatBackend, ChatEvent, ContactName, Direction, LinkState, MessageText};
use crate::port::doubles::chat::{ChatCall, ChatDouble, ChatScript, Waits, contact, line, slice};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{ShellControl, row_form};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellScreen, ShellView};
use crate::test_probes::{Page, key_press};
use crate::text::shell::{locking, side};

/// The own display name of the account of [`Run`], as the unlock screen gets it.
fn sam() -> ContactName {
    ContactName::chosen("Sam Rivera".to_owned())
}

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
    let note = LockNote {
        name: Some(sam()),
        ..LockNote::default()
    };
    assert_eq!(*run.locked.borrow(), [note]);
    // The shell is the one of a new window: nothing of the account stays.
    assert_eq!(run.model(), Shell::new());
}

#[test]
fn while_the_account_closes_the_page_shows_nothing_of_the_chat_and_nothing_to_press() {
    let script = ChatScript {
        hold: true,
        waits: Waits::Lock,
        page: Ok(slice(vec![line(
            0,
            Direction::Received,
            "see you at nine",
            0,
        )])),
        ..ChatScript::opened()
    };
    let mut run = Run::with(open_with_two(), script, Some(Tier::PasswordOnly));
    assert!(run.page.submit(&row_form(0), &[]));
    let of_the_account = ["Ada", "Bruno", "Sam Rivera", "see you at nine"];
    for text in of_the_account {
        assert!(run.html().contains(text), "{text} is not on the page");
    }
    assert!(run.press(ShellControl::Lock));
    let html = run.html();
    for text in of_the_account {
        assert!(!html.contains(text), "{text}: {html}");
    }
    for control in ["<form", "<button", "<input", "<textarea", "<a "] {
        assert!(!html.contains(control), "{control}: {html}");
    }
    // The account is still open: the page says that it closes, never that it is
    // locked.
    assert!(html.contains(&say(locking::TITLE)), "{html}");
    assert!(html.contains(&say(locking::TEXT)), "{html}");
    assert!(!html.to_lowercase().contains("locked"), "{html}");
    assert!(run.locked.borrow().is_empty());
    // Drawn again, as after a change of the window, it is the same page.
    run.page.redraw();
    assert_eq!(run.html(), html);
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
            draft_dropped: true,
            name: Some(sam()),
            ..LockNote::default()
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

#[test]
fn a_removal_that_the_chats_report_locks_with_no_press() {
    let mut script = held();
    let removal = ChatEvent::Link(LinkState::DeviceRemoved);
    script.events.push_back(removal);
    let mut run = Run::with(open_with_two(), script, Some(Tier::SystemLogin));
    run.page.redraw();
    let locks = |call: &&ChatCall| **call == ChatCall::Lock;
    assert_eq!(run.chat.calls().iter().filter(locks).count(), 1);
    assert_eq!(
        *run.locked.borrow(),
        [LockNote {
            removed: true,
            ..LockNote::default()
        }]
    );
}

#[test]
fn a_shell_first_drawn_on_a_removed_device_locks_and_never_starts() {
    let chat = Rc::new(ChatDouble::opened());
    let locked = Rc::new(RefCell::new(Vec::new()));
    let mut page = Page::open({
        let (chat, locked) = (Rc::clone(&chat), Rc::clone(&locked));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(OffsetHandle::utc);
            let locked = Rc::clone(&locked);
            let on_locked = Callback::new(move |note| locked.borrow_mut().push(note));
            rsx! {
                ShellScreen { tier: Some(Tier::SystemLogin), removed: true, on_locked }
            }
        }
    });
    page.redraw();
    page.redraw();
    // The wait for what the runtime reports is no call to the account.
    let mut calls = chat.calls();
    calls.retain(|call| *call != ChatCall::NextEvent);
    assert_eq!(calls, [ChatCall::Lock]);
    assert_eq!(
        *locked.borrow(),
        [LockNote {
            removed: true,
            ..LockNote::default()
        }]
    );
}

#[test]
fn a_removal_that_only_the_notices_find_during_a_lock_is_said_and_locks_once() {
    let chat = Rc::new(ChatDouble::new(ChatScript {
        waits: Waits::Lock,
        ..held()
    }));
    let locked = Rc::new(RefCell::new(Vec::new()));
    let found = Rc::new(Cell::new(None));
    let mut page = Page::open({
        let (chat, locked, found) = (Rc::clone(&chat), Rc::clone(&locked), Rc::clone(&found));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(OffsetHandle::utc);
            let shell = use_signal(open_with_two);
            let removed = use_signal(|| false);
            found.set(Some(removed));
            let locked = Rc::clone(&locked);
            let on_locked = Callback::new(move |note| locked.borrow_mut().push(note));
            rsx! {
                ShellView { shell, tier: Some(Tier::SystemLogin), removed: removed(), on_locked }
            }
        }
    });
    page.redraw();
    let form = ShellControl::Lock.form().unwrap_or_default();
    assert!(page.submit(form, &[]));
    let closing = page.html();
    assert!(closing.contains(&say(locking::TITLE)), "{closing}");
    // The state of the own devices is read while the account closes: the page
    // says nothing of it.
    let mut found = found.get().expect("the page was drawn");
    page.change(move || found.set(true));
    page.redraw();
    assert_eq!(page.html(), closing);
    assert!(locked.borrow().is_empty());

    chat.end_the_lock();
    page.redraw();
    let mut calls = chat.calls();
    calls.retain(|call| *call != ChatCall::NextEvent);
    assert_eq!(calls, [ChatCall::Lock]);
    let note = LockNote {
        removed: true,
        ..LockNote::default()
    };
    assert_eq!(*locked.borrow(), [note]);
}

/// What a button that locks names.
const LOCK_BUTTON: &str = "form=\"shell-lock\"";

/// The one button of `html` that locks: a submit button that is on, in the
/// focus order, with the words of the user menu.
#[track_caller]
fn assert_one_lock_button(html: &str, name: &str) {
    assert_eq!(html.matches(LOCK_BUTTON).count(), 1, "{name}: {html}");
    let at = html.find(LOCK_BUTTON).expect("the button");
    let from = html[..at].rfind("<button").expect("a button");
    let to = from + html[from..].find("</button>").expect("its end");
    let button = &html[from..to];
    assert!(button.contains("type=\"submit\""), "{name}: {button}");
    assert!(
        button.ends_with(&say(side::USER_MENU_LOCK)),
        "{name}: {button}"
    );
    for off in ["disabled", "tabindex", "autofocus", "inert"] {
        assert!(!button.contains(off), "{name}, {off}: {button}");
    }
}

/// Presses the button of `run` that locks: the port is asked once, and the page
/// of the lock is all that is left.
#[track_caller]
fn assert_locks(run: &mut Run, name: &str) {
    assert_eq!(run.html().matches("id=\"shell-lock\"").count(), 1, "{name}");
    assert!(run.press(ShellControl::Lock), "{name}");
    let locks = |call: &&ChatCall| **call == ChatCall::Lock;
    assert_eq!(run.chat.calls().iter().filter(locks).count(), 1, "{name}");
    let html = run.html();
    assert!(html.contains(&say(locking::TITLE)), "{name}: {html}");
    for left in ["role=\"dialog\"", "<form", "<button", "<input"] {
        assert!(!html.contains(left), "{name}, {left}: {html}");
    }
}

/// The shell at `start`, over a chat whose account does not end to close.
fn closing_slowly(start: Shell) -> Run {
    let script = ChatScript {
        waits: Waits::Lock,
        ..held()
    };
    Run::with(start, script, Some(Tier::SystemLogin))
}

#[test]
fn a_dialog_that_cannot_be_closed_has_a_way_to_lock_and_no_other_dialog_has() {
    let mut cannot_be_closed = Vec::new();
    for (name, shell, press) in each_step_inside() {
        let mut run = closing_slowly(shell);
        let dialog = |run: &Run| {
            let html = run.html();
            let from = html.find("role=\"dialog\"").expect("a dialog");
            (html[..from].to_owned(), html[from..].to_owned())
        };
        assert!(!dialog(&run).1.contains(LOCK_BUTTON), "{name}");
        run.apply(ShellEvent::User(press));
        let (behind, inside) = dialog(&run);
        run.page.send("keydown", 0, key_press(Key::Escape));
        if !run.model().dialog_open() {
            assert!(!inside.contains(LOCK_BUTTON), "{name}: {inside}");
            continue;
        }
        cannot_be_closed.push(name);
        assert_one_lock_button(&inside, name);
        // The other one of the page is on the layer behind, which takes no press
        // and no focus.
        assert_eq!(behind.matches(LOCK_BUTTON).count(), 1, "{name}: {behind}");
        let layer = behind.find("inert=\"true\"").expect("an inert layer");
        assert!(behind[layer..].contains(LOCK_BUTTON), "{name}: {behind}");
        assert_locks(&mut run, name);
    }
    assert_eq!(
        cannot_be_closed,
        [
            "accept the request",
            "delete the request",
            "delete all the requests",
            "add the card",
            "delete the contact",
            "erase the chat",
            "save the alias",
            "save the name of a device",
        ]
    );
}

#[test]
fn the_settings_have_a_way_to_lock_on_every_page() {
    let settings = || after(open_with_two(), UserEvent::SettingsPressed);
    let mut run = closing_slowly(settings());
    for page in [
        ShellControl::PageAccount,
        ShellControl::PageDevices,
        ShellControl::PageSecurity,
        ShellControl::PagePrivacy,
        ShellControl::PageLanguage,
        ShellControl::PageAccessibility,
        ShellControl::PageNodes,
    ] {
        assert!(run.press(page));
        assert_one_lock_button(&run.html(), "a page of the settings");
    }
    assert_locks(&mut run, "the settings");

    // Behind a question it is inert, as the rest of the menu.
    let html = Run::at(confirming()).html();
    let layer = html.find("class=\"settings-menu\" inert=\"true\"");
    assert!(
        html[layer.expect("inert")..].contains(LOCK_BUTTON),
        "{html}"
    );
}
