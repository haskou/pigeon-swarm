// SPDX-License-Identifier: AGPL-3.0-only
//! The conversation: how it opens, how its pages fill it, what the runtime
//! changes in it, and how it closes.

use super::{moved, refused};
use crate::model::shell::{
    AddFlow, AddPhase, Check, Conversation, Details, Main, PortAnswer, Refusal, Shell, ShellEffect,
    ShellEvent, UserEvent, Way,
};
use crate::port::chat::{
    ChatEvent, ContactPage, Direction, HistoryFault, HistorySlice, LinkState, MessageText,
};
use crate::port::doubles::chat::{added, at, contact, key, line, me, slice};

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
        Main::Home | Main::Contact(_) => panic!("no conversation is open: {:?}", shell.main),
    }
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
    assert_eq!(conversation(&shell), &Conversation::new(key(1)));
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
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.main, Main::Contact(Details::of(key(2))));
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
fn a_reset_slice_replaces_the_lines_and_forgets_the_sends_of_the_chat() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![
            line(7, Direction::Sent, "uno", 10),
            line(8, Direction::Sent, "dos", 11),
        ]),
    );
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::SendSubmitted(MessageText::new(
            "tres".to_owned(),
        ))),
    );
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Sent {
            to: key(1),
            text: MessageText::new("tres".to_owned()),
            origin: crate::model::shell::Origin::Typed,
            ticket: crate::model::shell::SendTicket::new(0),
            answer: Ok(crate::port::doubles::chat::sent_at(1, 9, "tres")),
        }),
    );
    assert!(shell.sends.contains_key(&key(1)));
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
    assert!(!shell.sends.contains_key(&key(1)));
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
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(1),
            page: None,
        }),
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

/// The event of a message of `byte` stored, with the newest page read after it.
fn received_with(byte: u8, lines: HistorySlice) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::Received {
        from: key(byte),
        page: Some(lines),
    })
}

#[test]
fn a_message_of_the_open_chat_that_brings_its_page_shows_its_row_with_no_read() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola", 10)]),
    );
    let effect = moved(
        &mut shell,
        received_with(
            1,
            slice(vec![
                line(0, Direction::Received, "hola", 10),
                line(1, Direction::Received, "otra vez", 11),
            ]),
        ),
    );
    assert_eq!(effect, ShellEffect::None);
    let chat = conversation(&shell);
    let texts: Vec<&str> = chat.lines.values().map(|l| l.text.as_text()).collect();
    assert_eq!(texts, ["hola", "otra vez"]);
    assert!(!chat.loading_newest);
    assert_eq!(chat.fault, None);
}

#[test]
fn a_page_that_comes_with_a_message_leaves_a_newest_read_in_flight_running() {
    // The chat opens; its first page is still being read when a message of
    // Ada brings the page read after it.
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let effect = moved(
        &mut shell,
        received_with(1, slice(vec![line(0, Direction::Received, "hola", 10)])),
    );
    assert_eq!(effect, ShellEffect::None);
    let chat = conversation(&shell);
    assert_eq!(chat.lines.len(), 1);
    // The read in flight still answers, and that answer ends it.
    assert!(chat.loading_newest);
    moved(
        &mut shell,
        page(
            1,
            None,
            slice(vec![line(0, Direction::Received, "hola", 10)]),
        ),
    );
    let chat = conversation(&shell);
    assert_eq!(chat.lines.len(), 1);
    assert!(!chat.loading_newest);
}

#[test]
fn a_page_that_comes_with_a_message_of_another_contact_changes_nothing() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let before = shell.clone();
    let effect = moved(
        &mut shell,
        received_with(2, slice(vec![line(0, Direction::Received, "x", 1)])),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell, before);
}

#[test]
fn a_message_of_the_open_chat_reads_the_newest_page() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(1),
            page: None,
        }),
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
fn a_message_of_another_contact_reads_nothing() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let before = shell.clone();
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(2),
            page: None,
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell, before);
}

#[test]
fn a_message_of_a_sender_the_list_does_not_hold_reads_the_list() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(7),
            page: None,
        }),
    );
    assert_eq!(effect, ShellEffect::LoadContacts);
}

#[test]
fn a_received_message_does_not_rebuild_the_composer() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let form = shell.composer(key(1));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received {
            from: key(1),
            page: None,
        }),
    );
    moved(
        &mut shell,
        page(1, None, slice(vec![line(0, Direction::Received, "x", 1)])),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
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
            text: MessageText::new("sin guardar".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].direction, Direction::Received);
    assert_eq!(local[0].text.as_text(), "sin guardar");
    assert_eq!(local[0].delivery, None);
    // One of another contact is not shown here: the open conversation and
    // its lines stay as they were.
    let before = shell.clone();
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(2),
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
