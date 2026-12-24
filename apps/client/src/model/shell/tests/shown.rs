// SPDX-License-Identifier: AGPL-3.0-only
//! Which chats are marked as shown, up to which message, and the number a row
//! draws.

use std::collections::VecDeque;

use super::conversation::{chatting, conversation, listed};
use super::requests::{DONE, accepted, accepting};
use super::{moved, port, refused, user};
use crate::model::shell::{
    EndPlace, FreshLine, FreshWords, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, ChatPage, ChatRowLine, ContactPage, Direction, HistoryPosition, HistorySlice,
    ListFault, RowKey, ShownFault,
};
use crate::port::doubles::chat::{at, chat_row, contact, key, line, request_list, row, slice};

/// The row of the chat with `byte`, whose newest message is of the contact, with
/// `unread` new ones.
fn unread_row(byte: u8, unread: u64) -> ChatRowLine {
    let name = if byte == 1 { "Ada" } else { "Bruno" };
    ChatRowLine {
        unread,
        ..chat_row(contact(byte, name), Direction::Received, "x", 7)
    }
}

/// The answer of a read of the chats: Ada with `ada` and Bruno with `bruno` new
/// messages.
fn chats(ada: u64, bruno: u64) -> ShellEvent {
    port(PortAnswer::ChatsLoaded(Ok(ChatPage {
        rows: vec![unread_row(1, ada), unread_row(2, bruno)],
        ..ChatPage::default()
    })))
}

/// An open shell, with no chat open, whose list was read with these numbers.
fn with_unread(ada: u64, bruno: u64) -> Shell {
    let mut shell = listed();
    shell.chats.rows = vec![unread_row(1, ada), unread_row(2, bruno)];
    shell
}

/// The page with messages of the contact at places 5 to `newest`.
fn page(newest: u64) -> HistorySlice {
    slice(
        (5..=newest)
            .map(|place| line(place, Direction::Received, "x", place))
            .collect(),
    )
}

/// `shell` with the chat of `byte` open at its newest message, at place 7.
fn open(shell: Shell, byte: u8) -> Shell {
    chatting(shell, byte, page(7))
}

/// The page says of the mark it shows now whether it is in view.
fn end(shell: &mut Shell, in_view: bool) -> ShellEffect {
    let place = conversation(shell).end_place().expect("an end mark");
    moved(shell, ShellEvent::End { place, in_view })
}

/// The mark of the chat with `byte` up to the message at `place`.
fn mark(byte: u8, place: u64) -> ShellEffect {
    ShellEffect::MarkShown {
        with: key(byte),
        row: row(place),
    }
}

/// The answer of that mark.
fn marked(byte: u8, place: u64, answer: Result<(), ShownFault>) -> ShellEvent {
    port(PortAnswer::MarkedShown {
        with: key(byte),
        row: row(place),
        answer,
    })
}

/// A message of the contact of the open chat, stored at `place`.
fn receives(shell: &mut Shell, byte: u8, place: u64) -> ShellEffect {
    moved(
        shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(byte) }),
    );
    moved(
        shell,
        port(PortAnswer::PageLoaded {
            with: key(byte),
            older: None,
            answer: Ok(page(place)),
        }),
    )
}

/// The numbers the rows of Ada and Bruno draw.
fn drawn(shell: &Shell) -> [u64; 2] {
    let column = shell.column();
    let of = |byte| {
        let row = column
            .rows
            .iter()
            .find(|row| row.contact.account == key(byte));
        row.expect("a row").unread
    };
    [of(1), of(2)]
}

#[test]
fn a_chat_that_is_closed_draws_the_number_of_the_library_and_the_open_one_ends_it() {
    let mut shell = with_unread(3, 240);
    assert_eq!(drawn(&shell), [3, 240]);
    shell = open(shell, 1);
    assert_eq!(end(&mut shell, true), mark(1, 7));
    let effect = moved(&mut shell, marked(1, 7, Ok(())));
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    moved(&mut shell, chats(0, 240));
    assert_eq!(drawn(&shell), [0, 240]);
}

#[test]
fn a_message_of_a_closed_chat_brings_the_number_the_library_gives() {
    let mut shell = open(with_unread(0, 0), 1);
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    assert_eq!(drawn(&shell), [0, 0], "the client counts nothing itself");
    moved(&mut shell, chats(0, 1));
    assert_eq!(drawn(&shell), [0, 1]);
}

#[test]
fn a_message_request_gives_no_number() {
    let mut shell = with_unread(0, 0);
    let from = Some(key(11));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::RequestsChanged { from }),
    );
    assert_eq!(drawn(&shell), [0, 0]);
    assert_eq!(shell.column().rows.len(), 2);
}

/// Answers `effects`, and every read they lead to, until none is left: Marta is a
/// contact and no request, and the library counts `unread` messages of hers.
#[track_caller]
fn lists_read(shell: &mut Shell, effects: [ShellEffect; 2], unread: u64) {
    let mut left = VecDeque::from(effects);
    for _ in 0..20 {
        let answer = match left.pop_front() {
            None => return,
            Some(ShellEffect::None) => continue,
            Some(ShellEffect::LoadRequests { op }) => PortAnswer::RequestsLoaded {
                op,
                answer: Ok(request_list(Vec::new())),
            },
            Some(ShellEffect::LoadContacts { .. }) => PortAnswer::ContactsLoaded(Ok(ContactPage {
                rows: vec![contact(1, "Ada"), contact(11, "Marta")],
                ..ContactPage::default()
            })),
            Some(ShellEffect::LoadChats { .. }) => PortAnswer::ChatsLoaded(Ok(ChatPage {
                rows: vec![ChatRowLine {
                    unread,
                    ..chat_row(contact(11, "Marta"), Direction::Received, "x", 7)
                }],
                ..ChatPage::default()
            })),
            Some(other) => panic!("no read of a list: {other:?}"),
        };
        left.push_back(moved(shell, port(answer)));
    }
    panic!("the lists are read for good");
}

#[test]
fn the_messages_of_an_accepted_request_are_new_in_its_chat_until_it_is_shown() {
    // The person read them on the page of the request, which marks nothing. In the
    // second case one more comes before any list was read after the accept.
    for (one_more, unread, first) in [(false, 2, 6), (true, 3, 5)] {
        let (mut shell, op) = accepting();
        let requests = moved(&mut shell, accepted(op, 11, Ok(DONE)));
        let event = ShellEvent::Runtime(ChatEvent::Received { from: key(11) });
        let more = if one_more {
            moved(&mut shell, event)
        } else {
            ShellEffect::None
        };
        lists_read(&mut shell, [requests, more], unread);
        let marta = shell.column().rows.remove(0);
        assert_eq!((marta.contact.account, marta.unread), (key(11), unread));

        shell = open(shell, 11);
        let over = FreshLine {
            over: at(first),
            words: FreshWords::Here(unread),
        };
        assert_eq!(conversation(&shell).fresh_line(), Some(over));
        assert_eq!(shell.spoken_wait(), None, "an opening says nothing");
        assert_eq!(end(&mut shell, true), mark(11, 7));
        assert_eq!(shell.unread(key(11)), 0);
    }
}

#[test]
fn a_list_that_cannot_be_read_draws_no_number() {
    let mut shell = with_unread(3, 4);
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(
        &mut shell,
        port(PortAnswer::ChatsLoaded(Err(ListFault::Store))),
    );
    assert_eq!(drawn(&shell), [0, 0]);
}

#[test]
fn a_chat_is_marked_up_to_its_newest_message_and_only_when_its_end_is_in_view() {
    let mut shell = open(with_unread(3, 0), 1);
    assert_eq!(drawn(&shell), [3, 0], "a page that was read marks nothing");
    assert_eq!(end(&mut shell, false), ShellEffect::None);
    assert_eq!(drawn(&shell), [3, 0]);
    assert_eq!(end(&mut shell, true), mark(1, 7));
}

#[test]
fn a_message_that_comes_while_the_end_is_out_of_view_stays_counted() {
    let mut shell = open(with_unread(0, 0), 1);
    end(&mut shell, true);
    moved(&mut shell, marked(1, 7, Ok(())));
    assert_eq!(end(&mut shell, false), ShellEffect::None);
    let effect = receives(&mut shell, 1, 8);
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    moved(&mut shell, chats(1, 0));
    assert_eq!(drawn(&shell), [1, 0]);
    // The end comes back: what was drawn there is marked already. The message
    // that waited is drawn now, and marked when its own mark says so.
    assert_eq!(end(&mut shell, true), ShellEffect::None);
    assert_eq!(drawn(&shell), [1, 0]);
    assert_eq!(end(&mut shell, true), mark(1, 8));
}

#[test]
fn an_end_mark_of_another_chat_opening_or_message_marks_nothing() {
    let mut shell = open(with_unread(3, 3), 1);
    let place = conversation(&shell).end_place().expect("an end mark");
    let others = [
        EndPlace {
            with: key(2),
            ..place
        },
        EndPlace {
            opening: place.opening + 1,
            ..place
        },
        EndPlace { at: at(6), ..place },
    ];
    for place in others {
        let event = ShellEvent::End {
            place,
            in_view: true,
        };
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
        assert_eq!(drawn(&shell), [3, 3]);
    }
}

#[test]
fn one_mark_runs_and_only_the_newest_message_waits() {
    let mut shell = open(with_unread(3, 0), 1);
    assert_eq!(end(&mut shell, true), mark(1, 7));
    for place in [8, 9] {
        receives(&mut shell, 1, place);
        moved(&mut shell, chats(1, 0));
        assert_eq!(end(&mut shell, true), ShellEffect::None, "one runs");
    }
    assert_eq!(moved(&mut shell, marked(1, 7, Ok(()))), mark(1, 9));
    let effect = moved(&mut shell, marked(1, 9, Ok(())));
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
}

#[test]
fn the_chat_left_while_its_mark_waits_is_marked_too() {
    let mut shell = open(with_unread(3, 3), 1);
    end(&mut shell, true);
    shell = open(shell, 2);
    assert_eq!(end(&mut shell, true), ShellEffect::None);
    shell = open(shell, 1);
    assert_eq!(drawn(&shell), [0, 0]);
    assert_eq!(moved(&mut shell, marked(1, 7, Ok(()))), mark(2, 7));
}

#[test]
fn the_open_chat_draws_no_number_while_its_mark_has_not_answered() {
    let mut shell = open(with_unread(3, 4), 1);
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [0, 4]);
    // A read of the list from before the mark does not bring it back.
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    moved(&mut shell, chats(3, 5));
    assert_eq!(drawn(&shell), [0, 5]);
    moved(&mut shell, marked(1, 7, Ok(())));
    assert_eq!(drawn(&shell), [0, 5], "until the chats are read after it");
    moved(&mut shell, chats(0, 5));
    assert_eq!(drawn(&shell), [0, 5]);
}

#[test]
fn a_read_of_the_chats_that_ran_with_the_mark_is_read_again() {
    let mut shell = open(with_unread(0, 0), 1);
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    end(&mut shell, true);
    moved(&mut shell, marked(1, 7, Ok(())));
    let effect = moved(&mut shell, chats(1, 1));
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    assert_eq!(drawn(&shell)[0], 0);
}

#[test]
fn a_mark_that_did_not_work_leaves_the_number() {
    let mut shell = open(with_unread(3, 0), 1);
    end(&mut shell, true);
    let answer = Err(ShownFault::Unclassified);
    assert_eq!(moved(&mut shell, marked(1, 7, answer)), ShellEffect::None);
    assert_eq!(drawn(&shell), [3, 0]);
    // The next time the end comes into view it is tried again.
    end(&mut shell, false);
    assert_eq!(end(&mut shell, true), mark(1, 7));
}

#[test]
fn an_unknown_message_reads_the_page_again_once_for_each_message() {
    let mut shell = open(with_unread(3, 0), 1);
    let unknown = Err(ShownFault::UnknownMessage);
    let again = ShellEffect::LoadPage {
        with: key(1),
        older: None,
    };
    end(&mut shell, true);
    assert_eq!(moved(&mut shell, marked(1, 7, unknown)), again);
    moved(
        &mut shell,
        port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(page(7)),
        }),
    );
    end(&mut shell, false);
    assert_eq!(end(&mut shell, true), mark(1, 7));
    let effect = moved(&mut shell, marked(1, 7, unknown));
    assert_eq!(effect, ShellEffect::None, "read once for message 7");
    receives(&mut shell, 1, 8);
    moved(&mut shell, chats(1, 0));
    assert_eq!(end(&mut shell, true), mark(1, 8));
    assert_eq!(moved(&mut shell, marked(1, 8, unknown)), again);
}

#[test]
fn an_unknown_message_of_a_chat_that_was_left_reads_nothing() {
    let mut shell = open(with_unread(3, 0), 1);
    end(&mut shell, true);
    shell = open(shell, 2);
    let effect = moved(&mut shell, marked(1, 7, Err(ShownFault::UnknownMessage)));
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn an_answer_no_mark_waits_for_is_refused_and_a_marked_chat_is_not_marked_again() {
    let mut shell = open(with_unread(0, 0), 1);
    assert_eq!(
        refused(&mut shell, marked(1, 7, Ok(()))),
        Refusal::Unexpected
    );
    end(&mut shell, true);
    let effect = moved(&mut shell, marked(1, 7, Ok(())));
    assert_eq!(effect, ShellEffect::None, "the number was 0 and stays");
    end(&mut shell, false);
    assert_eq!(end(&mut shell, true), ShellEffect::None);
}

#[test]
fn a_mark_that_answers_after_the_lock_changes_nothing() {
    let mut shell = open(with_unread(3, 0), 1);
    end(&mut shell, true);
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(
        refused(&mut shell, marked(1, 7, Ok(()))),
        Refusal::Unexpected
    );
}

/// The key of the message numbered `number` of a long history.
fn numbered(number: u64) -> RowKey {
    row(1_000 + number)
}

/// The newest page of `size` messages, as the backend numbers it, of a chat that
/// keeps `kept` and has had `written` so far: a page that holds all that is kept
/// starts at 0, and any other one at the place of its oldest message.
fn page_of(size: u64, kept: u64, written: u64) -> HistorySlice {
    let held = kept.min(written);
    let oldest = written - size.min(held);
    let first = if size >= held { 0 } else { oldest };
    let lines = (oldest..written).zip(first..).map(|(number, place)| {
        let mut line = line(place, Direction::Received, "x", number);
        line.row = numbered(number);
        line
    });
    slice(lines.collect())
}

/// The effects of the end mark of a chat at the retention `kept`, before and
/// after one more message comes, with pages of `size`.
fn marks_at_the_retention(size: u64, kept: u64) -> (HistoryPosition, HistoryPosition, ShellEffect) {
    let mut shell = chatting(with_unread(0, 0), 1, page_of(size, kept, 500));
    let first = conversation(&shell).end_place().expect("an end mark").at;
    end(&mut shell, true);
    let answered = port(PortAnswer::MarkedShown {
        with: key(1),
        row: numbered(499),
        answer: Ok(()),
    });
    moved(&mut shell, answered);
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    moved(
        &mut shell,
        port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(page_of(size, kept, 501)),
        }),
    );
    let second = conversation(&shell).end_place().expect("an end mark").at;
    let effect = end(&mut shell, true);
    (first, second, effect)
}

#[test]
fn a_chat_as_long_as_its_retention_still_marks_each_new_message() {
    let marked = ShellEffect::MarkShown {
        with: key(1),
        row: numbered(500),
    };
    let (first, second, effect) = marks_at_the_retention(99, 100);
    assert!(first < second, "a new message has a new end mark");
    assert_eq!(effect, marked);
    // Why the page is smaller than any retention: with a page as large, the
    // element of the end mark would stay the same, and say nothing.
    let (first, second, _) = marks_at_the_retention(100, 100);
    assert_eq!(first, second);
}
