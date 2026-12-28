// SPDX-License-Identifier: AGPL-3.0-only
//! Every dialog of the shell in a page: the screen behind it is inert, the
//! safe action asks for the focus, Escape takes the safe answer and no other
//! key answers anything.

use dioxus::html::input_data::keyboard_types::Key;

use super::{Run, open_with_two};
use crate::model::account_at::Without;
use crate::model::shell::{
    AddPhase, AddStep, Choice, Outcome, OwnCard, PortAnswer, Read, Shell, ShellEvent, UserEvent,
    Way,
};
use crate::port::chat::{CardFault, LocalNameText};
use crate::port::doubles::chat::{card_found, key as account};
use crate::port::space::{Fullness, Space};
use crate::test_probes::{asking_in_dialog, key_press};

/// `shell` after the press of `event`, which the model takes.
#[track_caller]
pub(super) fn after(mut shell: Shell, event: UserEvent) -> Shell {
    let outcome = shell.apply(ShellEvent::User(event));
    assert!(matches!(outcome, Outcome::Moved(_)), "{outcome:?}");
    shell
}

/// The settings page, read, with the confirmation of a retention open.
pub(super) fn confirming() -> Shell {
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
        ("the name of a device", super::device_name::asking()),
        ("retention", confirming()),
        ("use the new node", super::nodes::at_question()),
        ("remove a saved node", super::saved_nodes::at_question()),
        (
            "use a node without the account",
            super::node_account::at_question(Without::NotWorking),
        ),
        (
            "use the new node without the account",
            super::node_account::at_question_after_the_new_id(),
        ),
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
fn the_control_of_a_dialog_that_asks_for_the_focus_only_closes_it_or_is_its_field() {
    // The page gives the focus to what asks for it, so an Enter pressed too
    // soon, or meant for something else, lands there.
    for (name, shell) in each_dialog() {
        let html = Run::at(shell).html();
        let (asking, closes) = asking_in_dialog(&html);
        let named = ["alias", "the name of a device"].contains(&name);
        let field = named && asking.starts_with("input ");
        assert!(closes || field, "{name}: {asking}");
    }
    let answers = super::username::answers();
    assert!(answers.len() >= 15, "only {} answers", answers.len());
    for (name, shell) in answers {
        let html = Run::at(shell).html();
        let (asking, closes) = asking_in_dialog(&html);
        assert!(closes, "{name}: {asking}");
    }
}

/// Each press inside a dialog that turns the pressed control off, or takes it
/// away, with the dialog at that moment.
pub(super) fn each_step_inside() -> Vec<(&'static str, Shell, UserEvent)> {
    let dialog = |wanted: &str| {
        each_dialog()
            .into_iter()
            .find_map(|(name, shell)| (name == wanted).then_some(shell))
            .expect("a dialog of that name")
    };
    let no_card = || {
        let mut shell = dialog("add");
        shell.card = OwnCard::Failed(CardFault::Unreachable);
        shell
    };
    let preview = || {
        super::add::flow(
            Way::Card,
            AddPhase::CardRead {
                card: card_found(7),
                step: AddStep::Preview,
            },
        )
    };
    vec![
        (
            "search",
            dialog("add"),
            UserEvent::SearchSubmitted(super::add::typed("ana")),
        ),
        (
            "search with no own card",
            no_card(),
            UserEvent::SearchSubmitted(super::add::typed("ana")),
        ),
        (
            "make the own card again",
            no_card(),
            UserEvent::RetryCardPressed,
        ),
        (
            "accept the request",
            dialog("accept a request"),
            UserEvent::RequestConfirmed,
        ),
        (
            "delete the request",
            dialog("delete a request"),
            UserEvent::RequestConfirmed,
        ),
        (
            "delete all the requests",
            dialog("delete all requests"),
            UserEvent::RequestConfirmed,
        ),
        ("add the card", preview(), UserEvent::AddConfirmed),
        ("back to the card", preview(), UserEvent::BackPressed),
        (
            "delete the contact",
            dialog("delete contact"),
            UserEvent::DeleteConfirmed,
        ),
        (
            "erase the chat",
            dialog("erase this chat"),
            UserEvent::EraseConfirmed,
        ),
        (
            "save the alias",
            dialog("alias"),
            UserEvent::AliasSubmitted(LocalNameText::new("Ana".to_owned())),
        ),
        (
            "save the name of a device",
            dialog("the name of a device"),
            UserEvent::DeviceNameSubmitted(LocalNameText::new("Desk".to_owned())),
        ),
    ]
}

#[test]
fn a_dialog_keeps_the_focus_when_the_pressed_control_goes_off_or_away() {
    // The engine takes the focus from a control that is off, and a key press
    // outside the dialog reaches no listener: Escape would do nothing.
    for (name, shell, press) in each_step_inside() {
        let mut run = Run::at(shell);
        let title = "id=\"dialog-title\" tabindex=\"-1\" autofocus=true>";
        assert!(!run.html().contains(title), "{name}: {}", run.html());
        run.apply(ShellEvent::User(press));
        assert!(run.html().contains(title), "{name}: {}", run.html());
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
