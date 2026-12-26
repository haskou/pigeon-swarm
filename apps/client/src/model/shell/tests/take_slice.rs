// SPDX-License-Identifier: AGPL-3.0-only
//! Where the messages of a page go: each message is held once, at the place it
//! was read last, and no two messages are at one place.

use crate::model::shell::{Conversation, MessageKey};
use crate::port::chat::{Delivery, HistorySlice, Line, RowKey};
use crate::port::doubles::chat::{key, own_line, row, slice, told};
use crate::text::cut::LINES_PER_PIECE;

/// The own message `message` at `place`, sent, with the state of the change
/// `change`.
fn sent(place: u64, message: u64, change: u64) -> Line {
    Line {
        row: row(message),
        ..own_line(place, "x", told(change, Delivery::Sent))
    }
}

/// A chat that took each of `pages`, one after the other.
fn after(pages: Vec<Vec<Line>>) -> Conversation {
    let mut chat = Conversation::new(key(1));
    for lines in pages {
        chat.take_slice(slice(lines));
    }
    chat
}

/// Each place of `chat` with its message.
fn held(chat: &Conversation) -> Vec<(u64, RowKey)> {
    let lines = chat.lines.iter();
    lines.map(|(at, line)| (at.value(), line.row)).collect()
}

#[test]
fn two_pages_that_overlap_hold_each_message_once() {
    let page = |places: std::ops::Range<u64>| places.map(|at| sent(at, at, 1)).collect();
    let chat = after(vec![page(10..20), page(15..25), page(5..12)]);
    let all: Vec<_> = (5..25).map(|at| (at, row(at))).collect();
    assert_eq!(held(&chat), all);
}

#[test]
fn a_message_read_at_another_place_leaves_the_one_before() {
    let chat = after(vec![
        vec![sent(4, 4, 1), sent(5, 5, 1)],
        vec![sent(6, 4, 1)],
        vec![sent(7, 4, 1)],
    ]);
    assert_eq!(held(&chat), [(5, row(5)), (7, row(4))]);
    // Twice in one page: the last place counts.
    let chat = after(vec![vec![sent(4, 4, 1), sent(5, 4, 1), sent(6, 4, 1)]]);
    assert_eq!(held(&chat), [(6, row(4))]);
}

#[test]
fn a_place_that_another_message_takes_lets_the_first_one_go() {
    let first = vec![sent(4, 4, 1), sent(5, 5, 1)];
    let chat = after(vec![first.clone(), vec![sent(4, 9, 1)]]);
    assert_eq!(held(&chat), [(4, row(9)), (5, row(5))]);
    // The first one is read again elsewhere, in the same page or in a later one:
    // the message that took its place stays there.
    let both = [(4, row(9)), (5, row(5)), (6, row(4))];
    let same_page = after(vec![first.clone(), vec![sent(4, 9, 1), sent(6, 4, 1)]]);
    assert_eq!(held(&same_page), both);
    let later_page = after(vec![first, vec![sent(4, 9, 1)], vec![sent(6, 4, 1)]]);
    assert_eq!(held(&later_page), both);
}

#[test]
fn every_message_that_moved_by_one_place_is_held() {
    let at = |places: std::ops::Range<u64>, moved: u64| -> Vec<Line> {
        places.map(|at| sent(at + moved, at, 1)).collect()
    };
    for (from, to) in [(0, 1), (1, 0)] {
        let chat = after(vec![at(10..20, from), at(10..20, to)]);
        let all: Vec<_> = (10..20).map(|one| (one + to, row(one))).collect();
        assert_eq!(held(&chat), all);
    }
    let swapped = after(vec![
        vec![sent(4, 4, 1), sent(5, 5, 1)],
        vec![sent(4, 5, 1), sent(5, 4, 1)],
    ]);
    assert_eq!(held(&swapped), [(4, row(5)), (5, row(4))]);
}

#[test]
fn the_newest_delivery_state_stays_with_a_message_wherever_it_goes() {
    let state = |chat: &Conversation, one| chat.line(row(one)).and_then(|line| line.delivery);
    let newer = Some(told(7, Delivery::Sent));
    // At the same place, at another one, and after its place was taken in the page.
    for page in [
        vec![sent(4, 4, 2)],
        vec![sent(6, 4, 2)],
        vec![sent(4, 9, 1), sent(6, 4, 2)],
    ] {
        let chat = after(vec![vec![sent(4, 4, 7)], page]);
        assert_eq!(state(&chat, 4), newer);
    }
    let mut chat = after(vec![vec![sent(4, 4, 7)]]);
    chat.take_slice(HistorySlice {
        reset: true,
        ..slice(vec![sent(0, 4, 2)])
    });
    assert_eq!(state(&chat, 4), newer);
    // The control: a newer state replaces the older one.
    let chat = after(vec![vec![sent(4, 4, 7)], vec![sent(4, 4, 8)]]);
    assert_eq!(state(&chat, 4), Some(told(8, Delivery::Sent)));
}

#[test]
fn a_reset_slice_holds_its_messages_only_and_forgets_how_the_others_were_cut() {
    let long = |place| Line {
        text: crate::port::chat::MessageText::new(vec!["a line"; LINES_PER_PIECE * 3].join("\n")),
        ..sent(place, place, 1)
    };
    let mut chat = after(vec![vec![long(4), long(5)]]);
    for place in [4, 5] {
        let text = long(place).text;
        chat.cuts
            .more(MessageKey::Stored(row(place)), text.as_text())
            .expect("a long message");
    }
    let whole = |chat: &Conversation, one| chat.cuts.pieces(MessageKey::Stored(row(one)));
    assert_eq!((whole(&chat, 4), whole(&chat, 5)), (2, 2));
    chat.take_slice(HistorySlice {
        reset: true,
        ..slice(vec![Line {
            row: row(5),
            ..long(0)
        }])
    });
    assert_eq!(held(&chat), [(0, row(5))]);
    assert_eq!((whole(&chat, 4), whole(&chat, 5)), (1, 2));
}
