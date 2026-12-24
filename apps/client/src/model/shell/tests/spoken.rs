// SPDX-License-Identifier: AGPL-3.0-only
//! What the status region says of a message that comes: when it speaks, how
//! often, and what says nothing.

use super::conversation::{chatting, conversation, listed};
use super::{moved, port, refused, user};
use crate::model::shell::{Op, PortAnswer, Refusal, SPOKEN_EVERY, Shell, ShellEvent, UserEvent};
use crate::port::chat::{ChatEvent, Delivery, Direction, HistorySlice, MessageText, NotSavedWhy};
use crate::port::doubles::chat::{at, key, line, row, sent_at, slice, told};

/// The page of the messages of the contact at places 5 to `newest`.
fn page(newest: u64) -> HistorySlice {
    slice(
        (5..=newest)
            .map(|place| line(place, Direction::Received, "x", place))
            .collect(),
    )
}

/// The chat with Ada, open, with messages up to place 7.
fn open() -> Shell {
    chatting(listed(), 1, page(7))
}

/// A page of Ada was read for `older`.
fn read(older: Option<u64>, lines: HistorySlice) -> ShellEvent {
    port(PortAnswer::PageLoaded {
        with: key(1),
        older: older.map(at),
        answer: Ok(lines),
    })
}

/// A message of Ada, stored at `place`, and the page that brings it.
fn receives(shell: &mut Shell, place: u64) {
    moved(
        shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(shell, read(None, page(place)));
}

/// The number of the text in the region.
fn said(shell: &Shell) -> Option<u64> {
    conversation(shell).news.spoken.said()
}

/// The wait that runs.
#[track_caller]
fn wait(shell: &Shell) -> Op {
    shell.spoken_wait().expect("a wait")
}

/// The end of the wait `op`.
fn over(op: Op) -> ShellEvent {
    port(PortAnswer::Waited { op })
}

#[test]
fn a_message_that_is_drawn_in_the_open_chat_is_spoken_of_at_once() {
    let mut shell = open();
    assert_eq!((said(&shell), shell.spoken_wait()), (None, None));
    receives(&mut shell, 8);
    assert_eq!(said(&shell), Some(1));
    assert!(shell.spoken_wait().is_some());
    assert_eq!(SPOKEN_EVERY.as_secs(), 30);
}

#[test]
fn the_first_message_of_an_empty_chat_and_one_that_was_not_stored_are_spoken_of() {
    let mut shell = chatting(listed(), 1, slice(Vec::new()));
    receives(&mut shell, 5);
    assert_eq!(said(&shell), Some(1));
    let mut shell = open();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("x".to_owned()),
        }),
    );
    assert_eq!(said(&shell), Some(1));
}

#[test]
fn a_hundred_messages_in_thirty_seconds_are_announced_twice_at_most() {
    let mut shell = open();
    let mut texts = Vec::new();
    for place in 8..108 {
        receives(&mut shell, place);
        texts.push(said(&shell));
    }
    assert!(texts.iter().all(|text| *text == Some(1)));
    let first = wait(&shell);
    moved(&mut shell, over(first));
    assert_eq!(said(&shell), Some(2), "once at the end of the time");
    let second = wait(&shell);
    assert_ne!(first, second);
    moved(&mut shell, over(second));
    assert_eq!(said(&shell), Some(2), "nothing came in the second one");
    assert_eq!(shell.spoken_wait(), None);
    receives(&mut shell, 108);
    assert_eq!(said(&shell), Some(3));
}

#[test]
fn a_wait_ends_with_the_chat() {
    let mut shell = open();
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    let left = wait(&shell);
    let mut shell = chatting(shell, 2, slice(Vec::new()));
    assert_eq!((said(&shell), shell.spoken_wait()), (None, None));
    assert_eq!(refused(&mut shell, over(left)), Refusal::Unexpected);
    let mut shell = chatting(shell, 1, page(9));
    assert_eq!(refused(&mut shell, over(left)), Refusal::Unexpected);
    assert_eq!(said(&shell), None);
}

#[test]
fn a_wait_ends_with_the_lock() {
    let mut shell = open();
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    let left = wait(&shell);
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(shell.spoken_wait(), None);
    assert_eq!(refused(&mut shell, over(left)), Refusal::Unexpected);
}

#[test]
fn the_opening_of_a_chat_says_nothing() {
    let mut shell = open();
    assert_eq!(said(&shell), None);
    // Also when a message comes before the first page.
    shell = chatting(shell, 2, slice(Vec::new()));
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    receives(&mut shell, 8);
    assert_eq!(said(&shell), None);
}

#[test]
fn an_older_page_says_nothing() {
    let mut shell = open();
    moved(&mut shell, user(UserEvent::OlderPressed));
    let older = slice(vec![line(4, Direction::Received, "x", 4)]);
    moved(&mut shell, read(Some(5), older));
    assert_eq!(said(&shell), None);
}

#[test]
fn an_own_message_and_its_delivery_say_nothing() {
    let mut shell = open();
    moved(
        &mut shell,
        user(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
        }),
    );
    let ticket = shell.pending_of(key(1))[0].ticket;
    moved(
        &mut shell,
        port(PortAnswer::Sent {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
            origin: crate::model::shell::Origin::Typed,
            ticket,
            answer: Ok(sent_at(8, "hola")),
        }),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            with: key(1),
            row: row(8),
            told: told(2, Delivery::Sent),
        }),
    );
    assert_eq!(said(&shell), None);
}

#[test]
fn another_chat_and_a_message_request_say_nothing() {
    let mut shell = open();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    let from = Some(key(11));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::RequestsChanged { from }),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Unnamed {
            text: MessageText::new("x".to_owned()),
        }),
    );
    assert_eq!((said(&shell), shell.spoken_wait()), (None, None));
}

#[test]
fn a_message_that_waits_out_of_view_is_spoken_of_when_it_is_drawn() {
    let mut shell = open();
    let say = |shell: &mut Shell, in_view| {
        let place = conversation(shell).end_place().expect("an end mark");
        moved(shell, ShellEvent::End { place, in_view });
    };
    say(&mut shell, false);
    receives(&mut shell, 8);
    assert_eq!(said(&shell), None);
    say(&mut shell, true);
    assert_eq!(said(&shell), Some(1));
}

#[test]
fn a_dialog_ends_what_was_said_and_nothing_is_said_under_it() {
    let mut shell = open();
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    moved(&mut shell, user(UserEvent::AddPressed));
    assert!(shell.dialog_open());
    assert_eq!(said(&shell), None);
    receives(&mut shell, 10);
    let op = wait(&shell);
    moved(&mut shell, over(op));
    assert_eq!((said(&shell), shell.spoken_wait()), (None, None));
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    assert_eq!(said(&shell), None, "nothing old is said when it closes");
    receives(&mut shell, 11);
    assert!(said(&shell).is_some());
}

#[test]
fn nothing_is_said_while_the_settings_are_open() {
    let mut shell = open();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    receives(&mut shell, 8);
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert_eq!(said(&shell), None);
}
