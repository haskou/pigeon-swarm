// SPDX-License-Identifier: AGPL-3.0-only
//! Which answer of a page an open chat takes: only the one of a read that it
//! waits for, never the one of an opening before it.

use super::conversation::{conversation, listed};
use super::{moved, port, refused, user};
use crate::model::shell::{
    Conversation, Op, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, Stored, UserEvent,
};
use crate::port::chat::{ChatEvent, Direction, HistoryFault, HistorySlice};
use crate::port::doubles::chat::{at, key, line, slice};

/// What a page came to.
type Answer = Result<HistorySlice, HistoryFault>;

/// The answer `answer` of the read that `effect` asked for.
#[track_caller]
fn answer_to(effect: &ShellEffect, answer: Answer) -> ShellEvent {
    let ShellEffect::LoadPage(read) = *effect else {
        panic!("no read of a page: {effect:?}");
    };
    port(PortAnswer::PageLoaded { read, answer })
}

/// A page with one message at `place`.
fn page(place: u64) -> HistorySlice {
    slice(vec![line(place, Direction::Received, "hola", 1)])
}

/// The places that the open chat holds.
fn places(shell: &Shell) -> Vec<u64> {
    let lines = &conversation(shell).lines;
    lines.keys().map(|place| place.value()).collect()
}

/// Whether the open chat waits for its newest page, and for an older one.
fn waits(shell: &Shell) -> (bool, bool) {
    let chat = conversation(shell);
    (chat.reads_newest(), chat.reads_older())
}

/// Opens the chat with `byte`; gives the read of its newest page.
fn open(shell: &mut Shell, byte: u8) -> ShellEffect {
    moved(shell, user(UserEvent::ChatPressed(key(byte))))
}

/// Opens Ada, Bruno and Ada again, with `read` for each opening of Ada, which gives
/// the read that then waits, and hands over `late`, the answer of the first one: it
/// is refused, and the chat, which waits as `waiting` and holds `held`, still does.
/// Then the second read has its own answer, `page(49)`.
#[track_caller]
fn comes_late(
    read: impl Fn(&mut Shell) -> ShellEffect,
    late: Answer,
    waiting: (bool, bool),
    held: &[u64],
) {
    let mut shell = listed();
    let first = read(&mut shell);
    open(&mut shell, 2);
    let second = read(&mut shell);
    let refusal = refused(&mut shell, answer_to(&first, late));
    assert_eq!(refusal, Refusal::Unexpected);
    assert_eq!(waits(&shell), waiting);
    assert_eq!(conversation(&shell).fault(), None);
    assert_eq!(places(&shell), held);

    moved(&mut shell, answer_to(&second, Ok(page(49))));
    assert_eq!(waits(&shell), (false, false));
    assert_eq!(places(&shell), [&[49], held].concat());
}

/// The read of the newest page of Ada, who opens.
fn newest(shell: &mut Shell) -> ShellEffect {
    open(shell, 1)
}

/// The read of the page before the message at 50 of Ada, who opens.
fn older(shell: &mut Shell) -> ShellEffect {
    let newest = open(shell, 1);
    moved(shell, answer_to(&newest, Ok(page(50))));
    moved(shell, user(UserEvent::OlderPressed))
}

#[test]
fn a_late_newest_page_of_the_opening_before_is_not_taken_for_the_one_that_waits() {
    comes_late(newest, Ok(page(40)), (true, false), &[]);
}

#[test]
fn a_late_error_of_the_newest_page_of_the_opening_before_is_not_shown() {
    comes_late(newest, Err(HistoryFault::Damaged), (true, false), &[]);
}

#[test]
fn a_late_older_page_of_the_opening_before_is_not_taken_for_the_one_that_waits() {
    comes_late(older, Ok(page(48)), (false, true), &[50]);
}

#[test]
fn a_late_error_of_an_older_page_of_the_opening_before_is_not_shown() {
    comes_late(older, Err(HistoryFault::Damaged), (false, true), &[50]);
}

/// Which page a read asks for, and what it comes to.
#[derive(Debug, Clone, Copy)]
enum Came {
    /// The newest page.
    Newest,
    /// The newest page was not read, for this reason.
    NoNewest(HistoryFault),
    /// The page before the oldest message.
    Older,
    /// That page was not read, for this reason.
    NoOlder(HistoryFault),
    /// The history became shorter, so the read of that page brings the newest one.
    Shorter,
}

#[test]
fn the_fault_of_the_newest_page_goes_only_when_a_newest_page_comes() {
    use Came::{Newest, NoNewest, NoOlder, Older, Shorter};
    use HistoryFault::{Damaged, Store};
    let rows: [(&[Came], Option<HistoryFault>); 13] = [
        (&[Newest], None),
        (&[NoNewest(Store)], Some(Store)),
        (&[NoNewest(Store), Older], Some(Store)),
        (&[NoNewest(Store), NoOlder(Damaged)], Some(Store)),
        (&[NoNewest(Store), NoOlder(Damaged), Older], Some(Store)),
        (&[NoNewest(Store), Newest], None),
        (&[NoNewest(Store), Shorter], None),
        (&[NoNewest(Store), NoNewest(Damaged)], Some(Damaged)),
        (&[Newest, NoOlder(Store)], Some(Store)),
        (&[Newest, NoOlder(Store), Older], None),
        (&[Newest, NoOlder(Store), Newest], None),
        (&[Newest, NoOlder(Damaged), NoNewest(Store)], Some(Store)),
        (
            &[Newest, NoOlder(Damaged), NoNewest(Store), Older],
            Some(Store),
        ),
    ];
    for (order, fault) in rows {
        let mut chat = Conversation::new(key(1));
        for (number, came) in (0..).zip(order) {
            let (older, answer) = match *came {
                Newest => (None, Ok(page(50))),
                NoNewest(fault) => (None, Err(fault)),
                Older => (Some(at(50)), Ok(page(49))),
                NoOlder(fault) => (Some(at(50)), Err(fault)),
                Shorter => (
                    Some(at(50)),
                    Ok(HistorySlice {
                        reset: true,
                        ..page(9)
                    }),
                ),
            };
            let read = chat.asks(Op::new(number), older);
            assert!(chat.answered(read, answer).is_ok(), "{order:?}");
        }
        assert_eq!(chat.fault(), fault, "{order:?}");
        assert_eq!(chat.is_known(), fault.is_none(), "{order:?}");
    }
}

#[test]
fn a_chat_counts_as_read_only_when_its_newest_page_came() {
    let mut chat = Conversation::new(key(1));
    let read = chat.asks(Op::new(0), None);
    assert!(chat.answered(read, Err(HistoryFault::Store)).is_ok());
    let read = chat.asks(Op::new(1), Some(at(50)));
    assert!(chat.answered(read, Ok(page(49))).is_ok());
    assert_eq!(chat.read, Stored::Reading);
    let read = chat.asks(Op::new(2), None);
    assert!(chat.answered(read, Ok(page(50))).is_ok());
    assert_eq!(chat.read, Stored::Read);
}

/// The open chat with Ada while two reads of its newest page run: the one of its
/// opening, and the one of a message that came since.
fn two_reads() -> (Shell, ShellEffect, ShellEffect) {
    let mut shell = listed();
    let first = open(&mut shell, 1);
    let received = ShellEvent::Runtime(ChatEvent::Received { from: key(1) });
    let last = moved(&mut shell, received);
    (shell, first, last)
}

#[test]
fn an_error_of_a_read_that_a_newer_one_replaced_is_not_shown() {
    let (mut shell, first, last) = two_reads();
    let fault = Err(HistoryFault::Damaged);
    let refusal = refused(&mut shell, answer_to(&first, fault));
    assert_eq!(refusal, Refusal::Unexpected);
    assert_eq!(waits(&shell), (true, false));
    assert!(conversation(&shell).is_reading());
    // The one of the last read is.
    moved(&mut shell, answer_to(&last, Err(HistoryFault::Store)));
    assert_eq!(waits(&shell), (false, false));
    assert_eq!(conversation(&shell).fault(), Some(HistoryFault::Store));
}

#[test]
fn a_page_of_a_read_that_a_newer_one_replaced_brings_its_messages_and_ends_nothing() {
    let (mut shell, first, last) = two_reads();
    moved(&mut shell, answer_to(&first, Ok(page(4))));
    assert_eq!(places(&shell), [4]);
    assert_eq!(waits(&shell), (true, false));
    assert!(conversation(&shell).is_reading());
    moved(&mut shell, answer_to(&last, Ok(page(5))));
    assert_eq!(places(&shell), [4, 5]);
    assert_eq!(waits(&shell), (false, false));
    assert!(conversation(&shell).is_known());
}

#[test]
fn a_page_of_a_replaced_read_that_comes_after_the_last_one_is_refused() {
    let (mut shell, first, last) = two_reads();
    moved(&mut shell, answer_to(&last, Ok(page(5))));
    let refusal = refused(&mut shell, answer_to(&first, Ok(page(4))));
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn a_chat_is_empty_only_once_the_last_read_says_so() {
    let (mut shell, first, last) = two_reads();
    moved(&mut shell, answer_to(&first, Ok(slice(Vec::new()))));
    let chat = conversation(&shell);
    assert!(chat.is_reading() && !chat.is_known() && !shell.awaits_answer());
    moved(&mut shell, answer_to(&last, Ok(slice(Vec::new()))));
    assert!(conversation(&shell).is_known());
}
