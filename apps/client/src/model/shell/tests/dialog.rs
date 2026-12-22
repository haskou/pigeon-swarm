// SPDX-License-Identifier: AGPL-3.0-only
//! A dialog holds the shell: while one is open nothing is sent, retried or
//! opened behind it, so the rule does not rest on the page marking the screen
//! inert. Each dialog has its own opening; every one is checked.

use super::conversation::{chatting, listed};
use super::keep::{page, save};
use super::nodes::{another_node, question_over};
use super::{moved, refused};
use crate::model::shell::{Choice, Refusal, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent};
use crate::port::chat::{Direction, MessageText};
use crate::port::doubles::chat::{at, key, line, slice};

/// The press of `event`.
fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

/// The chat with Ada, one received message read.
fn with_ada() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hi", 1)]),
    )
}

/// The details of Ada open.
fn on_ada() -> Shell {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    shell
}

/// Each dialog of the shell, open: its name and the shell.
fn each_dialog() -> Vec<(&'static str, Shell)> {
    let mut add = with_ada();
    moved(&mut add, user(UserEvent::AddPressed));
    let mut erase = with_ada();
    moved(&mut erase, user(UserEvent::EraseThisPressed));
    let mut pick = with_ada();
    moved(&mut pick, user(UserEvent::ErasePickPressed));
    let mut removal = on_ada();
    moved(&mut removal, user(UserEvent::DeletePressed));
    let mut alias = on_ada();
    moved(&mut alias, user(UserEvent::AliasPressed));
    let mut keep = page(None);
    moved(&mut keep, save(Choice::Newest, "1,000"));
    // Settings over the chat with Ada, so a send behind the question is refused.
    let node = question_over(with_ada(), &another_node());
    vec![
        ("add", add),
        ("erase this chat", erase),
        ("erase pick", pick),
        ("delete contact", removal),
        ("alias", alias),
        ("retention", keep),
        ("use the new node", node),
    ]
}

#[test]
fn every_dialog_is_open_for_the_shell() {
    for (name, shell) in each_dialog() {
        assert!(shell.dialog_open(), "{name}");
    }
    assert!(!with_ada().dialog_open());
    assert!(!on_ada().dialog_open());
    assert!(!page(None).dialog_open());
}

#[test]
fn nothing_is_sent_retried_or_opened_behind_an_open_dialog() {
    for (name, shell) in each_dialog() {
        for event in [
            UserEvent::SendSubmitted {
                to: key(1),
                text: MessageText::new("hello".to_owned()),
            },
            UserEvent::RetryPressed(at(0)),
            UserEvent::RetryPendingPressed(SendTicket::new(0)),
            UserEvent::ChatPressed(key(2)),
            UserEvent::SendMessagePressed,
        ] {
            let mut shell = shell.clone();
            let refusal = refused(&mut shell, user(event.clone()));
            assert_eq!(refusal, Refusal::Unexpected, "{name}: {event:?}");
        }
    }
}

#[test]
fn a_message_goes_again_once_the_dialog_is_closed() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::AddPressed));
    let send = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("hello".to_owned()),
    };
    refused(&mut shell, user(send.clone()));
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    assert!(!shell.dialog_open());
    let effect = moved(&mut shell, user(send));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
}
