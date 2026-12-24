// SPDX-License-Identifier: AGPL-3.0-only
//! What the port answers for the pages of the chats. The pages here are
//! scripted: only the library can make one, and only from its store.

use super::answer_of;
use crate::backend::chat::list::{Pages, walk};
use crate::port::chat::{ChatPage, ChatRowLine, ContactsCursor, Direction};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::{chat_row, contact};

/// The chat with the contact of `byte`.
fn chat(byte: u8) -> ChatRowLine {
    chat_row(contact(byte, "x"), Direction::Received, "hi", 1_000)
}

/// A page with the chats of `bytes` and `left_out` chats with no row; the next
/// one starts at `next`.
fn page(bytes: &[u8], left_out: usize, next: Option<u64>) -> Pages<u64, ChatRowLine> {
    Pages {
        rows: bytes.iter().map(|byte| chat(*byte)).collect(),
        unreadable: 0,
        left_out,
        next,
    }
}

/// The answer of the port for a read of at least `at_least` rows of `pages`.
fn read(at_least: usize, pages: Vec<Pages<u64, ChatRowLine>>) -> ChatPage {
    let mut pages = pages.into_iter();
    let read = block_on(walk(None, at_least, async |_| {
        Ok(pages.next().expect("a page was scripted"))
    }));
    answer_of(read.expect("the pages"), Vec::new(), |next| {
        next.map(ContactsCursor::new)
    })
}

#[test]
fn a_chat_that_cannot_be_read_is_counted_in_the_answer() {
    let answer = read(0, vec![page(&[1, 2], 1, None)]);
    assert_eq!(answer.rows, [chat(1), chat(2)]);
    assert_eq!(answer.unreadable, 1);
    assert_eq!(answer.more, None);
}

#[test]
fn the_answer_counts_the_chats_of_every_page_read_and_of_no_other() {
    let pages = || {
        vec![
            page(&[1], 1, Some(7)),
            page(&[], 2, Some(8)),
            page(&[2], 4, None),
        ]
    };
    let first = read(0, pages());
    assert_eq!(
        (first.unreadable, first.more),
        (1, Some(ContactsCursor::new(7)))
    );
    let all = read(usize::MAX, pages());
    assert_eq!(all.rows, [chat(1), chat(2)]);
    assert_eq!((all.unreadable, all.more), (7, None));
}

#[test]
fn chats_that_can_all_be_read_give_no_count() {
    assert_eq!(read(0, vec![page(&[1], 0, None)]).unreadable, 0);
}
