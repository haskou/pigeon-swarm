// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the side column, and what the runtime says about senders.

use super::{moved, report};
use crate::model::shell::{Contacts, PortAnswer, Shell, ShellEffect, ShellEvent, UNNAMED_KEPT};
use crate::port::chat::{ChatEvent, ContactPage, ListFault, MessageText};
use crate::port::doubles::chat::{contact, key};

fn open() -> Shell {
    let mut shell = Shell::new();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Started(Ok(report()))),
    );
    shell
}

fn loaded(answer: Result<ContactPage, ListFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::ContactsLoaded(answer))
}

#[test]
fn a_read_list_replaces_the_rows_and_its_count_of_unreadable_contacts() {
    let mut shell = open();
    let page = ContactPage {
        rows: vec![contact(2, "Bruno"), contact(3, "Chen")],
        unreadable: 2,
    };
    assert_eq!(
        moved(&mut shell, loaded(Ok(page.clone()))),
        ShellEffect::None
    );
    assert_eq!(
        shell.contacts,
        Contacts {
            rows: page.rows,
            unreadable: 2,
            loading: false,
            again: false,
            fault: None,
        }
    );
}

#[test]
fn a_list_that_could_not_be_read_keeps_the_rows_and_says_why() {
    for fault in [ListFault::Store, ListFault::Closed, ListFault::Unclassified] {
        let mut shell = open();
        moved(&mut shell, loaded(Err(fault)));
        assert_eq!(shell.contacts.rows, report().contacts.rows);
        assert_eq!(shell.contacts.fault, Some(fault));
        assert!(!shell.contacts.loading);
    }
}

#[test]
fn a_message_from_a_contact_of_the_list_asks_for_nothing() {
    let mut shell = open();
    let before = shell.clone();
    let event = ShellEvent::Runtime(ChatEvent::Received {
        from: key(1),
        page: None,
    });
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    assert_eq!(shell, before);
}

#[test]
fn a_message_from_a_sender_the_list_does_not_hold_reads_the_list_once() {
    let mut shell = open();
    let event = ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
        from: key(9),
        text: MessageText::new("hi".to_owned()),
    });
    assert_eq!(moved(&mut shell, event.clone()), ShellEffect::LoadContacts);
    assert!(shell.contacts.loading);
    // A read runs: a second message asks for no second one.
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
}

#[test]
fn an_unnamed_message_is_kept_for_the_session_newest_last() {
    let mut shell = open();
    for n in 0..UNNAMED_KEPT + 3 {
        let text = MessageText::new(format!("message {n}"));
        let effect = moved(&mut shell, ShellEvent::Runtime(ChatEvent::Unnamed { text }));
        assert_eq!(effect, ShellEffect::None);
    }
    assert_eq!(shell.unnamed.len(), UNNAMED_KEPT);
    assert_eq!(shell.unnamed[0].as_text(), "message 3");
    assert_eq!(
        shell.unnamed[UNNAMED_KEPT - 1].as_text(),
        format!("message {}", UNNAMED_KEPT + 2)
    );
}

#[test]
fn an_unnamed_message_is_kept_before_the_open_answered_too() {
    let mut shell = Shell::new();
    let text = MessageText::new("early".to_owned());
    moved(&mut shell, ShellEvent::Runtime(ChatEvent::Unnamed { text }));
    assert_eq!(shell.unnamed.len(), 1);
}

#[test]
fn a_change_while_a_read_runs_drops_that_answer_and_reads_the_list_again() {
    let mut shell = open();
    let unknown = |byte| {
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(byte),
            page: None,
        })
    };
    assert_eq!(moved(&mut shell, unknown(8)), ShellEffect::LoadContacts);
    // A second sender the list does not hold, while that read runs: the read
    // may have started before it was added, so one more read is queued.
    assert_eq!(moved(&mut shell, unknown(9)), ShellEffect::None);
    assert!(shell.contacts.again);
    let stale = ContactPage {
        rows: vec![contact(1, "Ada"), contact(8, "Hugo")],
        unreadable: 0,
    };
    assert_eq!(
        moved(&mut shell, loaded(Ok(stale))),
        ShellEffect::LoadContacts
    );
    // The answer of the read that was overtaken changed nothing.
    assert_eq!(shell.contacts.rows, report().contacts.rows);
    assert!(shell.contacts.loading);
    assert!(!shell.contacts.again);
    let fresh = ContactPage {
        rows: vec![contact(1, "Ada"), contact(8, "Hugo"), contact(9, "Iris")],
        unreadable: 0,
    };
    assert_eq!(
        moved(&mut shell, loaded(Ok(fresh.clone()))),
        ShellEffect::None
    );
    assert_eq!(shell.contacts.rows, fresh.rows);
    assert!(!shell.contacts.loading);
}

#[test]
fn a_list_read_that_was_overtaken_never_closes_the_open_chat() {
    let mut shell = open();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(8),
            page: None,
        }),
    );
    // The new contact arrives by another way and its chat opens.
    shell.contacts.rows.push(contact(8, "Hugo"));
    moved(
        &mut shell,
        ShellEvent::User(crate::model::shell::UserEvent::ChatPressed(key(8))),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(9),
            page: None,
        }),
    );
    // The overtaken read does not hold Hugo: its answer is dropped.
    let stale = ContactPage {
        rows: vec![contact(1, "Ada")],
        unreadable: 0,
    };
    moved(&mut shell, loaded(Ok(stale)));
    assert!(matches!(
        shell.main,
        crate::model::shell::Main::Conversation(ref chat) if chat.with == key(8)
    ));
}
