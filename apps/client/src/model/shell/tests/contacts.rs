// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the side column, and what the runtime says about senders.

use super::{moved, refused, reload, report};
use crate::model::shell::{
    Contacts, PortAnswer, REQUEST_CAP, Refusal, Shell, ShellEffect, ShellEvent, UNNAMED_KEPT,
    UserEvent,
};
use crate::port::chat::{
    ChatEvent, ContactPage, ContactsCursor, ListFault, MessageText, NotSavedWhy,
};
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
        more: None,
    };
    assert_eq!(
        moved(&mut shell, loaded(Ok(page.clone()))),
        ShellEffect::LoadChats { keep: 0 }
    );
    assert_eq!(
        shell.contacts,
        Contacts {
            rows: page.rows,
            unreadable: 2,
            more: None,
            loading: false,
            again: false,
            fault: None,
            asked: Vec::new(),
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
fn a_message_from_a_contact_of_the_list_reads_the_chats_and_not_the_contacts() {
    let mut shell = open();
    let mut expected = shell.clone();
    expected.chats.loading = true;
    let event = ShellEvent::Runtime(ChatEvent::Received { from: key(1) });
    assert_eq!(moved(&mut shell, event), ShellEffect::LoadChats { keep: 0 });
    assert_eq!(shell, expected);
}

#[test]
fn a_message_from_a_sender_the_list_does_not_hold_reads_the_list_once() {
    let mut shell = open();
    let event = ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
        from: key(9),
        why: NotSavedWhy::Other,
        text: MessageText::new("hi".to_owned()),
    });
    let effect = moved(&mut shell, event.clone());
    assert_eq!(effect, reload(&shell));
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
    assert_eq!(shell.unnamed[0].text.as_text(), "message 3");
    assert_eq!(
        shell.unnamed[UNNAMED_KEPT - 1].text.as_text(),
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
    let unknown = |byte| ShellEvent::Runtime(ChatEvent::Received { from: key(byte) });
    let effect = moved(&mut shell, unknown(8));
    assert_eq!(effect, reload(&shell));
    // A second sender the list does not hold, while that read runs: the read
    // may have started before it was added, so one more read is queued. The
    // chats do not wait for it.
    assert_eq!(
        moved(&mut shell, unknown(9)),
        ShellEffect::LoadChats { keep: 0 }
    );
    assert!(shell.contacts.again);
    let stale = ContactPage {
        rows: vec![contact(1, "Ada"), contact(8, "Hugo")],
        unreadable: 0,
        more: None,
    };
    let effect = moved(&mut shell, loaded(Ok(stale)));
    assert_eq!(effect, reload(&shell));
    // The answer of the read that was overtaken changed nothing.
    assert_eq!(shell.contacts.rows, report().contacts.rows);
    assert!(shell.contacts.loading);
    assert!(!shell.contacts.again);
    let fresh = ContactPage {
        rows: vec![contact(1, "Ada"), contact(8, "Hugo"), contact(9, "Iris")],
        unreadable: 0,
        more: None,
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
        ShellEvent::Runtime(ChatEvent::Received { from: key(8) }),
    );
    // The new contact arrives by another way and its chat opens.
    shell.contacts.rows.push(contact(8, "Hugo"));
    moved(
        &mut shell,
        ShellEvent::User(crate::model::shell::UserEvent::ChatPressed(key(8))),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(9) }),
    );
    // The overtaken read does not hold Hugo: its answer is dropped.
    let stale = ContactPage {
        rows: vec![contact(1, "Ada")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, loaded(Ok(stale)));
    assert!(matches!(
        shell.main,
        crate::model::shell::Main::Conversation(ref chat) if chat.with == key(8)
    ));
}

/// The shell with one page of contacts shown and a second one behind it.
fn with_a_second_page() -> Shell {
    let mut shell = open();
    let first = ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno")],
        unreadable: 0,
        more: Some(ContactsCursor::new(4)),
    };
    moved(&mut shell, loaded(Ok(first)));
    shell
}

fn more_loaded(answer: Result<ContactPage, ListFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::MoreContactsLoaded(answer))
}

fn more_pressed() -> ShellEvent {
    ShellEvent::User(UserEvent::MoreContactsPressed)
}

#[test]
fn the_first_page_keeps_the_cursor_of_the_next_one() {
    let shell = with_a_second_page();
    assert_eq!(shell.contacts.more, Some(ContactsCursor::new(4)));
    assert_eq!(shell.contacts.rows.len(), 2);
}

#[test]
fn show_more_reads_the_page_after_the_rows_and_one_read_runs_at_a_time() {
    let mut shell = with_a_second_page();
    assert_eq!(
        moved(&mut shell, more_pressed()),
        ShellEffect::LoadMoreContacts(ContactsCursor::new(4))
    );
    assert!(shell.contacts.loading);
    assert_eq!(refused(&mut shell, more_pressed()), Refusal::Busy);
}

#[test]
fn show_more_is_refused_when_the_rows_are_the_whole_list() {
    let mut shell = open();
    assert_eq!(refused(&mut shell, more_pressed()), Refusal::Unexpected);
}

#[test]
fn the_next_page_comes_after_the_rows_and_brings_the_new_cursor_and_count() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let second = ContactPage {
        rows: vec![contact(3, "Chen")],
        unreadable: 1,
        more: None,
    };
    assert_eq!(
        moved(&mut shell, more_loaded(Ok(second))),
        ShellEffect::None
    );
    let names: Vec<_> = shell
        .contacts
        .rows
        .iter()
        .map(|row| row.name.text().to_owned())
        .collect();
    assert_eq!(names, ["Ada", "Bruno", "Chen"]);
    assert_eq!(shell.contacts.more, None);
    assert_eq!(shell.contacts.unreadable, 1);
    assert!(!shell.contacts.loading);
}

#[test]
fn a_contact_the_shell_shows_already_is_not_shown_twice() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let second = ContactPage {
        rows: vec![contact(2, "Bruno"), contact(3, "Chen")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, more_loaded(Ok(second)));
    assert_eq!(shell.contacts.rows.len(), 3);
}

#[test]
fn a_list_that_changed_since_the_page_before_is_read_again_from_the_first_page() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let effect = moved(&mut shell, more_loaded(Err(ListFault::Changed)));
    // The rows stay while the list is read again, as many as were shown.
    assert_eq!(effect, ShellEffect::LoadContacts { keep: 2 });
    assert_eq!(shell.contacts.rows.len(), 2);
    assert!(shell.contacts.loading);
    assert_eq!(shell.contacts.fault, None);
    // The read from the first page replaces the rows and the cursor.
    let fresh = ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno"), contact(5, "Eve")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, loaded(Ok(fresh.clone())));
    assert_eq!(shell.contacts.rows, fresh.rows);
    assert_eq!(shell.contacts.more, None);
}

#[test]
fn a_page_that_could_not_be_read_keeps_the_rows_and_the_cursor_and_says_why() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    assert_eq!(
        moved(&mut shell, more_loaded(Err(ListFault::Store))),
        ShellEffect::None
    );
    assert_eq!(shell.contacts.rows.len(), 2);
    assert_eq!(shell.contacts.more, Some(ContactsCursor::new(4)));
    assert_eq!(shell.contacts.fault, Some(ListFault::Store));
    assert!(!shell.contacts.loading);
    // The press can be made again, and a page that is read clears the fault.
    moved(&mut shell, more_pressed());
    let second = ContactPage {
        rows: vec![contact(3, "Chen")],
        ..ContactPage::default()
    };
    moved(&mut shell, more_loaded(Ok(second)));
    assert_eq!(shell.contacts.fault, None);
}

#[test]
fn a_change_while_the_next_page_is_read_drops_that_page_and_reads_the_list_again() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let unknown = ShellEvent::Runtime(ChatEvent::Received { from: key(9) });
    assert_eq!(moved(&mut shell, unknown), ShellEffect::None);
    assert!(shell.contacts.again);
    let late = ContactPage {
        rows: vec![contact(3, "Chen")],
        unreadable: 0,
        more: None,
    };
    let effect = moved(&mut shell, more_loaded(Ok(late)));
    assert_eq!(effect, ShellEffect::LoadContacts { keep: 2 });
    // The page that was overtaken added nothing.
    assert_eq!(shell.contacts.rows.len(), 2);
    assert!(!shell.contacts.again);
    assert!(shell.contacts.loading);
}

#[test]
fn a_list_read_again_asks_for_as_many_rows_as_the_person_has_scrolled_to() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let second = ContactPage {
        rows: vec![contact(3, "Chen"), contact(6, "Fay")],
        unreadable: 0,
        more: Some(ContactsCursor::new(5)),
    };
    moved(&mut shell, more_loaded(Ok(second)));
    let event = ShellEvent::Runtime(ChatEvent::Received { from: key(9) });
    assert_eq!(
        moved(&mut shell, event),
        ShellEffect::LoadContacts { keep: 4 }
    );
}

#[test]
fn a_conversation_with_a_contact_of_a_later_page_stays_open_when_the_list_is_read_again() {
    let mut shell = with_a_second_page();
    moved(&mut shell, more_pressed());
    let second = ContactPage {
        rows: vec![contact(3, "Chen")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, more_loaded(Ok(second)));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(3))));
    // A read that asked for the three rows shown comes back with all of them.
    let fresh = ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno"), contact(3, "Chen")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, loaded(Ok(fresh)));
    assert!(matches!(
        shell.main,
        crate::model::shell::Main::Conversation(ref chat) if chat.with == key(3)
    ));
}

fn received(byte: u8) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::Received { from: key(byte) })
}

#[test]
fn the_same_unlisted_sender_reads_the_list_once_however_many_messages_it_sends() {
    let mut shell = open();
    let effect = moved(&mut shell, received(9));
    assert_eq!(effect, reload(&shell));
    // The read that ran finds no row for the sender (it is on a page not scrolled to).
    moved(&mut shell, loaded(Ok(report().contacts)));
    for _ in 0..3 {
        assert_eq!(moved(&mut shell, received(9)), ShellEffect::None);
    }
    assert!(!shell.contacts.loading);
}

#[test]
fn a_contact_on_a_page_not_scrolled_to_does_not_read_the_list_per_message() {
    let mut shell = with_a_second_page();
    assert_eq!(moved(&mut shell, received(7)), reload(&shell));
    let first = ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno")],
        unreadable: 0,
        more: Some(ContactsCursor::new(5)),
    };
    moved(&mut shell, loaded(Ok(first)));
    assert_eq!(moved(&mut shell, received(7)), ShellEffect::None);
    assert!(!shell.contacts.loading);
}

#[test]
fn a_sender_a_first_page_read_shows_is_forgotten() {
    let mut shell = open();
    moved(&mut shell, received(9));
    assert_eq!(shell.contacts.asked, [key(9)]);
    let shown = ContactPage {
        rows: vec![contact(1, "Ada"), contact(9, "Iris")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, loaded(Ok(shown)));
    assert_eq!(shell.contacts.asked, []);
}

#[test]
fn only_the_newest_senders_asked_about_are_remembered() {
    let mut shell = open();
    for byte in 100..100 + u8::try_from(REQUEST_CAP).expect("a small cap") + 3 {
        moved(&mut shell, received(byte));
        moved(&mut shell, loaded(Ok(report().contacts)));
    }
    assert_eq!(shell.contacts.asked.len(), REQUEST_CAP);
    assert_eq!(shell.contacts.asked[0], key(103));
    // The oldest was forgotten: its next message asks again.
    assert_eq!(moved(&mut shell, received(100)), reload(&shell));
}
