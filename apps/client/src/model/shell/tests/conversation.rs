// SPDX-License-Identifier: AGPL-3.0-only
//! The conversation: how it opens, how its pages fill it, what the runtime
//! changes in it, and how it closes.

use std::collections::BTreeSet;

use super::composer::{answered, submit};
use super::{moved, refused, reload};
use crate::model::shell::{
    AddFlow, AddPhase, Check, Composer, ComposerPhase, ContactProfile, Conversation, Details,
    LocalLine, Main, Origin, Pending, PortAnswer, Refusal, SendTicket, Shell, ShellEffect,
    ShellEvent, UserEvent, Way,
};
use crate::port::chat::{
    ChatEvent, ContactPage, Direction, HistoryFault, HistorySlice, LinkState, MessageText,
    NotSavedWhy, SendFault, SendOutcome,
};
use crate::port::doubles::chat::{added, at, contact, held_only, key, line, me, row, slice};

/// An open shell whose side column holds Ada (1) and Bruno (2).
pub(super) fn listed() -> Shell {
    let mut shell = Shell::new();
    shell.link = crate::model::shell::Link::Open(LinkState::Connected);
    shell.me = Some(me("Sam Rivera", "sam"));
    shell.contacts.rows = vec![contact(1, "Ada"), contact(2, "Bruno")];
    shell
}

/// `shell` with the conversation of `byte` open and its newest page read
/// with `lines`.
pub(super) fn chatting(mut shell: Shell, byte: u8, lines: HistorySlice) -> Shell {
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::ChatPressed(key(byte))),
    );
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(byte),
            older: None,
            answer: Ok(lines),
        }),
    );
    shell
}

/// The open conversation of `shell`.
#[track_caller]
pub(super) fn conversation(shell: &Shell) -> &Conversation {
    match &shell.main {
        Main::Conversation(conversation) => conversation,
        Main::Home | Main::Contact(_) | Main::Requests(_) => {
            panic!("no conversation is open: {:?}", shell.main)
        }
    }
}

/// `shell` with one of everything it can keep for the chat with `byte`: the
/// mark of a message sent again, a line of this session, a failed row, and a
/// composer with a text in its box.
pub(super) fn holding(mut shell: Shell, byte: u8) -> Shell {
    let text = |text: &str| MessageText::new(text.to_owned());
    shell.sent_again.insert(key(byte), BTreeSet::from([row(0)]));
    shell.local.insert(
        key(byte),
        vec![LocalLine {
            number: 0,
            text: text("not stored"),
        }],
    );
    shell.pending.insert(
        key(byte),
        vec![Pending {
            ticket: SendTicket::new(u64::from(byte)),
            origin: Origin::Typed,
            text: text("not sent"),
            after: Some(at(0)),
            known: true,
            source: None,
            failed: Some(SendFault::NotSent),
        }],
    );
    shell.composers.insert(
        key(byte),
        Composer {
            phase: ComposerPhase::Ready,
            form: 4,
            refill: Some(text("typed")),
        },
    );
    shell
}

/// The page answer for `byte`.
fn page(byte: u8, older: Option<u64>, lines: HistorySlice) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(byte),
        older: older.map(at),
        answer: Ok(lines),
    })
}

#[test]
fn a_chat_row_opens_its_conversation_and_reads_the_newest_page() {
    let mut shell = listed();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    let first = Conversation {
        opening: 1,
        ..Conversation::new(key(1))
    };
    assert_eq!(conversation(&shell), &first);
    assert!(conversation(&shell).loading_newest);
}

#[test]
fn a_row_the_list_does_not_hold_opens_nothing() {
    let mut shell = listed();
    let refusal = refused(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(9))));
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn the_row_of_the_open_chat_reads_nothing_again() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let before = shell.clone();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell, before);
}

#[test]
fn chat_details_opens_the_details_of_the_contact_of_the_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::DetailsPressed));
    let ShellEffect::LoadContactProfile { op, account } = effect else {
        panic!("no read of the profile in {effect:?}");
    };
    assert_eq!(account, key(2));
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            profile: ContactProfile::Loading(op),
            ..Details::of(key(2))
        })
    );
}

#[test]
fn chat_details_without_a_chat_is_refused() {
    let mut shell = listed();
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::DetailsPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn send_a_message_on_the_card_just_added_closes_the_flow_and_opens_the_chat() {
    let mut shell = listed();
    let ana = added(5, "Ana");
    shell.add = Some(AddFlow {
        way: Way::Card,
        phase: AddPhase::Added {
            added: ana.clone(),
            check: Check::Idle,
        },
    });
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(5),
            older: None
        }
    );
    assert_eq!(shell.add, None);
    assert_eq!(conversation(&shell).with, key(5));
    // The list read after the add may not be back yet: the contact the port
    // added is a row until it is.
    assert_eq!(shell.row(key(5)), Some(&ana.contact));
}

#[test]
fn send_a_message_in_the_details_opens_the_chat_of_that_contact() {
    let mut shell = listed();
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::ContactPressed(key(2))),
    );
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(2),
            older: None
        }
    );
    assert_eq!(conversation(&shell).with, key(2));
}

#[test]
fn send_a_message_with_no_contact_in_view_is_refused() {
    let mut shell = listed();
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_page_fills_the_lines_by_place_oldest_first() {
    let shell = chatting(
        listed(),
        1,
        slice(vec![
            line(4, Direction::Received, "hola", 10),
            line(5, Direction::Sent, "qué tal", 20),
        ]),
    );
    let chat = conversation(&shell);
    assert!(!chat.loading_newest);
    let places: Vec<u64> = chat.lines.keys().map(|place| place.value()).collect();
    assert_eq!(places, [4, 5]);
    assert_eq!(chat.older(), Some(at(4)));
}

#[test]
fn a_re_read_page_shows_each_position_once() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola", 10)]),
    );
    moved(
        &mut shell,
        page(
            1,
            None,
            slice(vec![
                line(0, Direction::Received, "hola", 10),
                line(1, Direction::Received, "otra vez", 11),
            ]),
        ),
    );
    let chat = conversation(&shell);
    assert_eq!(chat.lines.len(), 2);
    assert_eq!(chat.older(), None);
}

#[test]
fn a_reset_slice_replaces_the_lines() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![
            line(7, Direction::Sent, "uno", 10),
            line(8, Direction::Sent, "dos", 11),
        ]),
    );
    let reset = HistorySlice {
        lines: vec![line(0, Direction::Received, "nuevo", 30)],
        reset: true,
    };
    moved(&mut shell, page(1, None, reset));
    let places: Vec<u64> = conversation(&shell)
        .lines
        .keys()
        .map(|place| place.value())
        .collect();
    assert_eq!(places, [0]);
}

#[test]
fn older_reads_the_page_before_the_oldest_message() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(50, Direction::Received, "x", 1)]),
    );
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: Some(at(50))
        }
    );
    assert!(conversation(&shell).loading_older);
    // A second press waits for the first.
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::OlderPressed)),
        Refusal::Busy
    );
    moved(
        &mut shell,
        page(
            1,
            Some(50),
            slice(vec![line(49, Direction::Sent, "antes", 0)]),
        ),
    );
    let chat = conversation(&shell);
    assert!(!chat.loading_older);
    assert_eq!(chat.older(), Some(at(49)));
}

#[test]
fn an_older_page_of_the_opening_before_says_nothing_about_this_one() {
    let newest = slice(vec![line(50, Direction::Received, "x", 1)]);
    let mut shell = chatting(listed(), 1, newest);
    for event in [
        UserEvent::OlderPressed,
        UserEvent::ChatPressed(key(2)),
        UserEvent::ChatPressed(key(1)),
    ] {
        moved(&mut shell, ShellEvent::User(event));
    }
    for answer in [
        Ok(slice(vec![line(49, Direction::Received, "antes", 0)])),
        Ok(slice(Vec::new())),
        Err(HistoryFault::Store),
    ] {
        let late = ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: Some(at(50)),
            answer,
        });
        assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
        let chat = conversation(&shell);
        assert!(chat.is_reading());
        assert!(chat.lines.is_empty());
        assert_eq!(chat.fault, None);
    }
}

#[test]
fn a_message_sent_before_the_first_page_came_ends_the_reading_with_its_line() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(&mut shell, submit("hola"));
    assert!(conversation(&shell).is_reading());
    let stored = SendOutcome {
        row: row(0),
        warned: false,
        slice: slice(vec![line(0, Direction::Sent, "hola", 1)]),
    };
    answered(&mut shell, 1, "hola", Origin::Typed, Ok(stored));
    let chat = conversation(&shell);
    assert!(!chat.is_reading());
    assert_eq!(chat.lines.len(), 1);
}

#[test]
fn older_with_no_older_message_is_refused() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "x", 1)]),
    );
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::OlderPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_answer_of_the_newest_page_leaves_an_older_read_running() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(50, Direction::Received, "x", 1)]),
    );
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(
        &mut shell,
        page(1, None, slice(vec![line(51, Direction::Received, "y", 2)])),
    );
    let chat = conversation(&shell);
    assert!(chat.loading_older);
    assert!(!chat.loading_newest);
}

#[test]
fn a_page_that_was_not_read_keeps_its_fault_and_its_lines() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "x", 1)]),
    );
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Err(HistoryFault::Damaged),
        }),
    );
    let chat = conversation(&shell);
    assert_eq!(chat.fault, Some(HistoryFault::Damaged));
    assert_eq!(chat.lines.len(), 1);
    assert!(!chat.loading_newest);
}

#[test]
fn an_answer_for_another_conversation_is_refused() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    assert_eq!(
        refused(&mut shell, page(2, None, slice(vec![]))),
        Refusal::Unexpected
    );
    let mut home = listed();
    assert_eq!(
        refused(&mut home, page(1, None, slice(vec![]))),
        Refusal::Unexpected
    );
}

#[test]
fn a_message_of_the_open_chat_reads_the_newest_page() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    assert!(conversation(&shell).loading_newest);
}

#[test]
fn a_message_of_another_contact_reads_no_page_of_the_open_chat() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let mut expected = shell.clone();
    expected.chats.loading = true;
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    // Only the chats of the column are read.
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(shell, expected);
}

#[test]
fn a_message_of_a_sender_the_list_does_not_hold_reads_the_list() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(7) }),
    );
    assert_eq!(effect, reload(&shell));
}

#[test]
fn a_received_message_does_not_rebuild_the_composer() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let form = shell.composer(key(1));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(
        &mut shell,
        page(1, None, slice(vec![line(0, Direction::Received, "x", 1)])),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("y".to_owned()),
        }),
    );
    assert_eq!(shell.composer(key(1)), form);
}

#[test]
fn a_message_this_device_could_not_store_shows_for_this_session() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("sin guardar".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].text.as_text(), "sin guardar");
    // One of another contact is not shown here: the open conversation and
    // its lines stay as they were.
    let before = shell.clone();
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(2),
            why: NotSavedWhy::Other,
            text: MessageText::new("otra".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.main, before.main);
    assert_eq!(shell.local_of(key(1)), before.local_of(key(1)));
}

#[test]
fn a_message_not_stored_for_a_chat_that_is_not_open_shows_when_it_opens() {
    // The node was told to delete it: the session is the only place it is.
    let mut shell = chatting(listed(), 1, slice(vec![]));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(2),
            why: NotSavedWhy::Other,
            text: MessageText::new("otra".to_owned()),
        }),
    );
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    let local = shell.local_of(key(2));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].text.as_text(), "otra");
    // Leaving and opening the chat again keeps it.
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    assert_eq!(shell.local_of(key(2)).len(), 1);
}

#[test]
fn the_messages_not_stored_of_one_contact_are_bounded_newest_last() {
    let mut shell = listed();
    for n in 0..crate::model::shell::LOCAL_KEPT + 2 {
        moved(
            &mut shell,
            ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
                from: key(1),
                why: NotSavedWhy::Other,
                text: MessageText::new(format!("m{n}")),
            }),
        );
    }
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), crate::model::shell::LOCAL_KEPT);
    assert_eq!(local[0].text.as_text(), "m2");
}

#[test]
fn a_list_without_the_contact_closes_its_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 0,
            more: None,
        }))),
    );
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn home_leaves_the_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert_eq!(shell.main, Main::Home);
}

/// An open shell whose conversation with Ada (1), held by username, has read
/// `lines`.
fn held_chat(lines: Vec<crate::port::chat::Line>) -> Shell {
    let mut shell = listed();
    shell.contacts.rows[0] = held_only(1, "Ada");
    chatting(shell, 1, slice(lines))
}

#[test]
fn a_contact_held_by_username_awaits_an_answer_until_it_writes() {
    let mut shell = held_chat(Vec::new());
    assert!(shell.awaits_answer());
    // An own message does not prove that the contact accepted.
    moved(
        &mut shell,
        page(1, None, slice(vec![line(0, Direction::Sent, "hola", 10)])),
    );
    assert!(shell.awaits_answer());
    moved(
        &mut shell,
        page(1, None, slice(vec![line(1, Direction::Received, "hi", 11)])),
    );
    assert!(!shell.awaits_answer());
}

#[test]
fn a_message_the_contact_sent_that_this_device_could_not_store_ends_the_wait() {
    let mut shell = held_chat(Vec::new());
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("hi".to_owned()),
        }),
    );
    assert!(!shell.awaits_answer());
}

#[test]
fn the_wait_is_not_claimed_before_the_history_is_read_or_when_older_pages_exist() {
    let mut shell = listed();
    shell.contacts.rows[0] = held_only(1, "Ada");
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert!(!shell.awaits_answer(), "the first page is still read");
    // A page that is not the first one: older messages may hold an answer.
    let mut shell = held_chat(Vec::new());
    moved(
        &mut shell,
        page(1, None, slice(vec![line(50, Direction::Sent, "x", 1)])),
    );
    assert!(!shell.awaits_answer());
}

#[test]
fn a_contact_with_its_card_or_no_chat_open_awaits_nothing() {
    let mut shell = chatting(listed(), 1, slice(Vec::new()));
    assert!(!shell.awaits_answer());
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert!(!shell.awaits_answer());
}

#[test]
fn a_message_read_at_another_place_is_held_once() {
    // A row key names one element of the page: two lines with the same key
    // would break the list.
    let received = |place, key: u64| crate::port::chat::Line {
        row: row(key),
        ..line(place, Direction::Received, "x", 0)
    };
    let mut shell = chatting(listed(), 1, slice(vec![received(4, 4), received(5, 5)]));
    moved(&mut shell, page(1, None, slice(vec![received(6, 4)])));
    let rows: Vec<(u64, _)> = conversation(&shell)
        .lines
        .iter()
        .map(|(at, line)| (at.value(), line.row))
        .collect();
    assert_eq!(rows, [(5, row(5)), (6, row(4))]);
}
