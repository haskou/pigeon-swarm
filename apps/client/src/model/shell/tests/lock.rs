// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the press, the refusals while the account closes, and the
//! shell that is left when it is closed.

use super::{moved, refused, report};
use crate::model::shell::{
    OwnCard, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{CardText, ChatEvent, HistoryFault, MessageText, SearchText};
use crate::port::doubles::chat::{contact, key};

fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

/// A shell that holds what an unlocked account shows: the person, a contact,
/// the own card, a message nobody could name, and a draft of a message.
fn unlocked() -> Shell {
    let mut shell = Shell::new();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Started(Ok(report()))),
    );
    moved(&mut shell, user(UserEvent::AddPressed));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned())))),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Unnamed {
            text: MessageText::new("a secret that was written".to_owned()),
        }),
    );
    shell.composers.insert(
        contact(1, "Ada").account,
        crate::model::shell::Composer::default(),
    );
    shell
}

#[test]
fn the_press_asks_the_port_to_lock_and_marks_the_shell_as_locking() {
    let mut shell = unlocked();
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    assert!(shell.locking);
}

#[test]
fn every_press_is_refused_while_the_account_closes() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::LockPressed));
    for event in [
        UserEvent::LockPressed,
        UserEvent::HomePressed,
        UserEvent::AddPressed,
        UserEvent::SettingsPressed,
        UserEvent::SearchSubmitted(SearchText::new("ana".to_owned())),
        UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("one more".to_owned()),
        },
    ] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Busy);
    }
}

#[test]
fn the_answer_of_the_lock_leaves_the_shell_of_a_first_draw_and_goes_back_to_unlock() {
    let mut shell = unlocked();
    assert!(shell.me.is_some() && !shell.contacts.rows.is_empty());
    assert!(matches!(shell.card, OwnCard::Shown { .. }));
    assert!(!shell.unnamed.is_empty() && !shell.composers.is_empty());
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(
        moved(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
        ShellEffect::ReturnToUnlock
    );
    assert_eq!(shell, Shell::new());
}

#[test]
fn an_answer_of_the_lock_that_nobody_asked_for_is_refused() {
    let mut shell = unlocked();
    assert_eq!(
        refused(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_of_the_old_account_after_the_lock_is_refused() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, ShellEvent::Port(PortAnswer::Locked));
    for answer in [
        PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned()))),
        PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Err(HistoryFault::Closed),
        },
        PortAnswer::Locked,
    ] {
        assert_eq!(
            refused(&mut shell, ShellEvent::Port(answer)),
            Refusal::Unexpected
        );
    }
}
