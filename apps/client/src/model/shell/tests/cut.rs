// SPDX-License-Identifier: AGPL-3.0-only
//! "Show more of it": which message grows, what the page says of the press,
//! and that nothing else is touched.

use super::conversation::{chatting, conversation, holding, listed};
use super::{enter, moved, refused};
use crate::model::shell::{
    LOCAL_KEPT, MessageKey, PortAnswer, Refusal, SendTicket, Shell, ShellEffect, ShellEvent,
    UNNAMED_KEPT, UserEvent,
};
use crate::port::chat::{ChatEvent, Direction, HistorySlice, MessageText, NotSavedWhy};
use crate::port::doubles::chat::{key, line, row, slice};
use crate::text::cut::LINES_PER_PIECE;

/// A text of `pieces` pieces.
fn long(pieces: usize) -> String {
    vec!["a line"; LINES_PER_PIECE * pieces].join("\n")
}

/// A chat with one message of three pieces and one of a line.
fn with_a_long_message() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![
            line(0, Direction::Received, &long(3), 1),
            line(1, Direction::Received, "short", 2),
        ]),
    )
}

/// The stored message at `place`.
fn stored(place: u64) -> MessageKey {
    MessageKey::Stored(row(place))
}

fn more(message: MessageKey) -> ShellEvent {
    ShellEvent::User(UserEvent::MorePressed(message))
}

#[test]
fn each_press_draws_one_more_piece_and_the_last_one_says_that_it_is_the_last() {
    let mut shell = with_a_long_message();
    let long = stored(0);
    assert_eq!(conversation(&shell).cuts.pieces(long), 1);
    assert_eq!(conversation(&shell).cuts.last(), None);
    for (pieces, whole) in [(2, false), (3, true)] {
        assert_eq!(moved(&mut shell, more(long)), ShellEffect::None);
        let cuts = &conversation(&shell).cuts;
        assert_eq!(cuts.pieces(long), pieces);
        assert_eq!(cuts.last().map(|last| last.whole), Some(whole));
        assert_eq!(cuts.completed(long), whole);
        assert!(!cuts.completed(stored(1)));
    }
    assert_eq!(refused(&mut shell, more(long)), Refusal::Unexpected);
}

#[test]
fn two_presses_that_say_the_same_are_told_apart() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, &long(4), 1)]),
    );
    moved(&mut shell, more(stored(0)));
    let first = conversation(&shell).cuts.last().expect("a press");
    moved(&mut shell, more(stored(0)));
    let second = conversation(&shell).cuts.last().expect("a press");
    assert_eq!(first.whole, second.whole);
    assert_ne!(first.press, second.press);
}

#[test]
fn a_press_changes_neither_the_text_nor_the_composer() {
    let mut shell = holding(with_a_long_message(), 1);
    let before = shell.clone();
    moved(&mut shell, more(stored(0)));
    assert_eq!(conversation(&shell).lines, conversation(&before).lines);
    assert_eq!(shell.composers, before.composers);
}

#[test]
fn a_message_that_is_whole_or_not_there_takes_no_press() {
    let mut shell = with_a_long_message();
    for message in [
        stored(1),
        stored(9),
        MessageKey::Session(0),
        MessageKey::Pending(SendTicket::new(0)),
    ] {
        assert_eq!(refused(&mut shell, more(message)), Refusal::Unexpected);
    }
    assert_eq!(
        refused(&mut listed(), more(stored(0))),
        Refusal::Unexpected,
        "no chat is open"
    );
}

#[test]
fn a_dialog_over_the_chat_takes_the_press_away_and_ends_what_was_said() {
    let mut shell = with_a_long_message();
    moved(&mut shell, more(stored(0)));
    moved(&mut shell, ShellEvent::User(UserEvent::AddPressed));
    assert_eq!(conversation(&shell).cuts.last(), None);
    assert_eq!(refused(&mut shell, more(stored(0))), Refusal::Unexpected);
}

#[test]
fn any_other_press_ends_what_was_said_and_keeps_the_pieces() {
    let mut shell = with_a_long_message();
    moved(&mut shell, more(stored(0)));
    enter(
        &mut shell,
        ShellEvent::User(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
        }),
    );
    let cuts = &conversation(&shell).cuts;
    assert_eq!(cuts.last(), None);
    assert_eq!(cuts.pieces(stored(0)), 2);
}

#[test]
fn a_message_that_arrives_keeps_what_was_said_and_says_nothing_new() {
    let mut shell = with_a_long_message();
    moved(&mut shell, more(stored(0)));
    let said = conversation(&shell).cuts.last();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    assert_eq!(conversation(&shell).cuts.last(), said);
}

#[test]
fn a_chat_that_opens_again_is_cut_again() {
    let mut shell = with_a_long_message();
    moved(&mut shell, more(stored(0)));
    let shell = chatting(shell, 2, slice(Vec::new()));
    let shell = chatting(
        shell,
        1,
        slice(vec![line(0, Direction::Received, &long(3), 1)]),
    );
    let cuts = &conversation(&shell).cuts;
    assert_eq!(cuts.pieces(stored(0)), 1);
    assert_eq!(cuts.last(), None);
}

#[test]
fn a_message_kept_for_the_session_and_an_own_one_not_stored_yet_grow_too() {
    let mut shell = chatting(listed(), 1, slice(Vec::new()));
    let text = MessageText::new(long(2));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: text.clone(),
        }),
    );
    enter(
        &mut shell,
        ShellEvent::User(UserEvent::SendSubmitted { to: key(1), text }),
    );
    let number = shell.local_of(key(1))[0].number;
    let ticket = shell.pending_of(key(1))[0].ticket;
    for message in [MessageKey::Session(number), MessageKey::Pending(ticket)] {
        moved(&mut shell, more(message));
        assert!(conversation(&shell).cuts.completed(message), "{message:?}");
    }
}

#[test]
fn a_history_numbered_anew_without_the_message_ends_what_was_said_of_it() {
    for (place, stays) in [(0, true), (1, false)] {
        let mut shell = with_a_long_message();
        moved(&mut shell, more(stored(0)));
        let said = conversation(&shell).cuts.last();
        let anew = HistorySlice {
            reset: true,
            ..slice(vec![line(place, Direction::Received, &long(3), 1)])
        };
        moved(
            &mut shell,
            ShellEvent::Port(PortAnswer::PageLoaded {
                with: key(1),
                older: None,
                answer: Ok(anew),
            }),
        );
        let cuts = &conversation(&shell).cuts;
        assert_eq!(cuts.last(), said.filter(|_| stays), "place {place}");
        assert_eq!(cuts.pieces(stored(0)), if stays { 2 } else { 1 });
    }
}

/// A message of three pieces that this device could not store.
fn arrives(shell: &mut Shell) {
    let event = ChatEvent::ReceivedNotSaved {
        from: key(1),
        why: NotSavedWhy::Other,
        text: MessageText::new(long(3)),
    };
    moved(shell, ShellEvent::Runtime(event));
}

#[test]
fn a_message_of_the_session_past_the_bound_ends_what_was_said_of_it() {
    // The oldest message goes when one more comes, and the next one stays.
    for (pressed, stays) in [(0, false), (1, true)] {
        let mut shell = chatting(listed(), 1, slice(Vec::new()));
        for _ in 0..LOCAL_KEPT {
            arrives(&mut shell);
        }
        let message = MessageKey::Session(shell.local_of(key(1))[pressed].number);
        moved(&mut shell, more(message));
        let said = conversation(&shell).cuts.last();
        assert!(said.is_some());
        arrives(&mut shell);
        let cuts = &conversation(&shell).cuts;
        assert_eq!(cuts.last(), said.filter(|_| stays), "{pressed}");
        assert_eq!(cuts.pieces(message), if stays { 2 } else { 1 });
    }
}

#[test]
fn a_message_of_an_unnamed_sender_grows_with_no_chat_open() {
    let mut shell = listed();
    for lines in [1, 2] {
        let text = MessageText::new(long(lines));
        moved(&mut shell, ShellEvent::Runtime(ChatEvent::Unnamed { text }));
    }
    let [short, tall] = [0, 1].map(|place: usize| shell.unnamed[place].number);
    moved(&mut shell, more(MessageKey::Session(tall)));
    assert_eq!(shell.cuts.pieces(MessageKey::Session(tall)), 2);
    assert_eq!(shell.cuts.pieces(MessageKey::Session(short)), 1);
}

#[test]
fn a_message_of_an_unnamed_sender_past_the_bound_ends_what_was_said_of_it() {
    let arrives = |shell: &mut Shell| {
        let text = MessageText::new(long(3));
        moved(shell, ShellEvent::Runtime(ChatEvent::Unnamed { text }));
    };
    // The oldest message goes when one more comes, and the next one stays.
    for (pressed, stays) in [(0, false), (1, true)] {
        let mut shell = listed();
        for _ in 0..UNNAMED_KEPT {
            arrives(&mut shell);
        }
        let message = MessageKey::Session(shell.unnamed[pressed].number);
        moved(&mut shell, more(message));
        let said = shell.cuts.last();
        assert!(said.is_some());
        arrives(&mut shell);
        assert_eq!(shell.cuts.last(), said.filter(|_| stays), "{pressed}");
        assert_eq!(shell.cuts.pieces(message), if stays { 2 } else { 1 });
    }
}
