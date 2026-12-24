// SPDX-License-Identifier: AGPL-3.0-only
//! The line over the first new message of a chat: where it stands, what it says
//! and when there is none.

use super::conversation::{chatting, conversation, listed};
use super::{moved, port, user};
use crate::model::shell::{
    FreshLine, FreshWords, PortAnswer, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{ChatEvent, ChatRowLine, Direction, HistorySlice};
use crate::port::doubles::chat::{at, chat_row, contact, key, line, slice};

/// The page of the messages at `places`: those of `own` are own ones.
fn page(places: std::ops::RangeInclusive<u64>, own: &[u64]) -> HistorySlice {
    slice(
        places
            .map(|place| {
                let direction = if own.contains(&place) {
                    Direction::Sent
                } else {
                    Direction::Received
                };
                line(place, direction, "x", place)
            })
            .collect(),
    )
}

/// A shell whose list says that `unread` messages of Ada are new, the newest one
/// stored at `time_ms`.
fn with_unread(unread: u64, time_ms: u64) -> Shell {
    let mut shell = listed();
    shell.chats.rows = vec![ChatRowLine {
        unread,
        ..chat_row(contact(1, "Ada"), Direction::Received, "x", time_ms)
    }];
    shell
}

/// The line of the open chat: over which place, and what it says.
fn the_line(shell: &Shell) -> Option<FreshLine> {
    conversation(shell).fresh_line()
}

/// The line over `place` that says `words`.
fn over(place: u64, words: FreshWords) -> FreshLine {
    FreshLine {
        over: at(place),
        words,
    }
}

/// The answer of the page of the messages at `places`, asked with `older`.
fn answer(older: Option<u64>, places: std::ops::RangeInclusive<u64>) -> ShellEvent {
    port(PortAnswer::PageLoaded {
        with: key(1),
        older: older.map(at),
        answer: Ok(page(places, &[])),
    })
}

/// The end mark of the page says that it is in view, and the chat is marked.
fn is_shown(shell: &mut Shell) {
    let place = conversation(shell).end_place().expect("an end mark");
    let effect = moved(
        shell,
        ShellEvent::End {
            place,
            in_view: true,
        },
    );
    let ShellEffect::MarkShown { with, row } = effect else {
        panic!("no mark: {effect:?}");
    };
    moved(
        shell,
        port(PortAnswer::MarkedShown {
            with,
            row,
            answer: Ok(()),
        }),
    );
}

#[test]
fn the_line_stands_over_the_first_new_message_and_counts_no_own_one() {
    let shell = chatting(with_unread(3, 9), 1, page(1..=9, &[8]));
    assert_eq!(the_line(&shell), Some(over(6, FreshWords::Here(3))));
}

#[test]
fn a_chat_with_nothing_new_has_no_line() {
    let shell = chatting(with_unread(0, 9), 1, page(1..=9, &[]));
    assert_eq!(the_line(&shell), None);
}

#[test]
fn the_line_stays_after_the_mark_and_a_later_message_does_not_move_it() {
    let mut shell = chatting(with_unread(1, 9), 1, page(1..=9, &[]));
    assert_eq!(the_line(&shell), Some(over(9, FreshWords::Here(1))));
    is_shown(&mut shell);
    assert_eq!(the_line(&shell), Some(over(9, FreshWords::Here(1))));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(&mut shell, answer(None, 2..=10));
    // Its form follows the messages under it.
    assert_eq!(the_line(&shell), Some(over(9, FreshWords::Here(2))));
}

#[test]
fn the_line_goes_with_the_chat() {
    let shell = chatting(with_unread(3, 9), 1, page(1..=9, &[]));
    let mut shell = chatting(shell, 2, slice(Vec::new()));
    shell.chats.rows[0].unread = 0;
    let shell = chatting(shell, 1, page(1..=9, &[]));
    assert_eq!(the_line(&shell), None);
}

#[test]
fn with_more_new_messages_than_the_page_holds_the_line_says_how_many_until_the_first_is_read() {
    // 80 are new, and a page holds 50.
    let mut shell = chatting(with_unread(80, 199), 1, page(150..=199, &[]));
    assert_eq!(the_line(&shell), Some(over(150, FreshWords::Many(80))));
    is_shown(&mut shell);
    assert_eq!(the_line(&shell), Some(over(150, FreshWords::Many(80))));
    moved(&mut shell, user(UserEvent::OlderPressed));
    moved(&mut shell, answer(Some(150), 100..=149));
    assert_eq!(the_line(&shell), Some(over(120, FreshWords::Here(80))));
}

#[test]
fn a_number_and_a_page_that_do_not_fit_together_give_no_line() {
    // The page has a newer message than the list.
    let shell = chatting(with_unread(2, 8), 1, page(1..=9, &[]));
    assert_eq!(the_line(&shell), None);
    // The whole chat has fewer messages of the contact than the number.
    let shell = chatting(with_unread(5, 3), 1, page(0..=3, &[]));
    assert_eq!(the_line(&shell), None);
}
