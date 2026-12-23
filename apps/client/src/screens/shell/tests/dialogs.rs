// SPDX-License-Identifier: AGPL-3.0-only
//! Every dialog of the shell in a page: the screen behind it is inert, the
//! safe action asks for the focus, Escape takes the safe answer and no other
//! key answers anything.

use dioxus::html::input_data::keyboard_types::Key;

use super::{Run, open_with_two};
use crate::model::shell::{Choice, Outcome, PortAnswer, Read, Shell, ShellEvent, UserEvent};
use crate::port::doubles::chat::key as account;
use crate::port::space::{Fullness, Space};
use crate::test_probes::key_press;

/// `shell` after the press of `event`, which the model takes.
fn after(mut shell: Shell, event: UserEvent) -> Shell {
    let outcome = shell.apply(ShellEvent::User(event));
    assert!(matches!(outcome, Outcome::Moved(_)), "refused");
    shell
}

/// The settings page, read, with the confirmation of a retention open.
fn confirming() -> Shell {
    let mut shell = after(open_with_two(), UserEvent::SettingsPressed);
    let Some(Read::Loading(op)) = shell.settings.as_ref().map(|settings| settings.read) else {
        panic!("the page does not read the space");
    };
    let answer = PortAnswer::SpaceLoaded {
        op,
        answer: Ok(Space {
            fullness: Fullness::of(97, 100),
            keep: None,
        }),
    };
    let _: Outcome = shell.apply(ShellEvent::Port(answer));
    after(
        shell,
        UserEvent::KeepSubmitted {
            choice: Choice::Newest,
            typed: "1,000".to_owned(),
        },
    )
}

/// Each dialog, open over the shell it covers, with its name.
fn each_dialog() -> Vec<(&'static str, Shell)> {
    let chat = after(open_with_two(), UserEvent::ChatPressed(account(1)));
    let details = after(open_with_two(), UserEvent::ContactPressed(account(1)));
    let mut dialogs = vec![
        ("add", after(chat.clone(), UserEvent::AddPressed)),
        (
            "erase this chat",
            after(chat.clone(), UserEvent::EraseThisPressed),
        ),
        ("erase pick", after(chat, UserEvent::ErasePickPressed)),
        (
            "delete contact",
            after(details.clone(), UserEvent::DeletePressed),
        ),
        ("alias", after(details, UserEvent::AliasPressed)),
        ("retention", confirming()),
        ("use the new node", super::nodes::at_question()),
    ];
    dialogs.extend(super::username::dialogs());
    dialogs.extend(super::requests::each_question());
    dialogs
}

#[test]
fn a_dialog_covers_a_screen_that_is_inert_and_asks_for_the_focus_once() {
    for (name, shell) in each_dialog() {
        let run = Run::at(shell);
        let html = run.html();
        assert_eq!(html.matches("role=\"dialog\"").count(), 1, "{name}");
        assert!(html.contains("inert=\"true\""), "{name}: {html}");
        // The menu of the user bar asks for the focus when it opens, which a closed
        // menu never does; the count is of the dialog and what follows it.
        let from = html.find("role=\"dialog\"").expect("a dialog");
        assert_eq!(
            html[from..].matches("autofocus=true").count(),
            1,
            "{name}: {html}"
        );
        assert_eq!(run.page.listener_count("keydown"), 1, "{name}");
    }
}

#[test]
fn with_no_dialog_nothing_is_inert_and_no_key_is_heard() {
    for shell in [
        open_with_two(),
        after(open_with_two(), UserEvent::ChatPressed(account(1))),
        after(open_with_two(), UserEvent::ContactPressed(account(1))),
    ] {
        let run = Run::at(shell);
        assert!(!run.html().contains("inert"));
        assert_eq!(run.page.listener_count("keydown"), 0);
    }
}

#[test]
fn no_draw_of_the_shell_writes_inert_as_false() {
    // The page script sets `inert` with `setAttribute` unless the attribute is
    // one of its boolean names, and a present attribute is inert whatever its
    // text: a `false` written would lock the whole screen. The check reads the
    // writes the window receives, not the text the test renderer prints.
    let mut starts = vec![
        open_with_two(),
        after(open_with_two(), UserEvent::ChatPressed(account(1))),
        after(open_with_two(), UserEvent::ContactPressed(account(1))),
        after(open_with_two(), UserEvent::SettingsPressed),
    ];
    starts.extend(each_dialog().into_iter().map(|(_, shell)| shell));
    for shell in starts {
        let mut run = Run::at(shell);
        assert_eq!(run.page.inert_set_to_false(), 0, "first draw");
        if run.model().dialog_open() {
            run.page.send("keydown", 0, key_press(Key::Escape));
            assert!(!run.model().dialog_open());
            assert_eq!(run.page.inert_set_to_false(), 0, "after the close");
        }
    }
}

#[test]
fn escape_closes_each_dialog_and_no_other_key_does() {
    for (name, shell) in each_dialog() {
        let mut run = Run::at(shell);
        for other in [Key::Enter, Key::Character("y".to_owned()), Key::Tab] {
            run.page.send("keydown", 0, key_press(other));
            assert!(run.model().dialog_open(), "{name}");
        }
        run.page.send("keydown", 0, key_press(Key::Escape));
        assert!(!run.model().dialog_open(), "{name}: {:?}", run.model());
    }
}
