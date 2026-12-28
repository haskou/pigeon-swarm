// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the list of conversations on values with no profile: the cut of a preview, the
//! cursor of the page that follows, and the delivery of the store as the handle gives it. The
//! read of a real profile is in the handle tests.

use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history::{CopyOfRow as StoredCopy, Direction, RowCopy};

use super::*;
use crate::messenger::{CopyOfRow, DeviceDelivery};

const OWNER: u64 = 3;

fn preview(bytes: usize) -> PreviewLength {
    PreviewLength::new(bytes).unwrap()
}

fn size(rows: usize) -> ConversationListPageSize {
    ConversationListPageSize::new(rows).unwrap()
}

/// The cursor of the page after the one that `cursor` and `size` name.
fn next_cursor(
    order: Vec<Order>,
    (cursor, size): (Option<ConversationListCursor>, ConversationListPageSize),
    revisions: &mut Revisions<Order>,
) -> Result<Option<ConversationListCursor>, HandleError> {
    cut_of(order, (cursor, size), revisions).map(|cut| cut.next.map(ConversationListCursor::of))
}

fn cut(text: &str, bytes: usize) -> Vec<u8> {
    cut_preview(text.as_bytes(), preview(bytes)).to_vec()
}

#[test]
fn a_text_that_fits_is_the_whole_preview() {
    assert_eq!(cut("short", 16), b"short");
    assert_eq!(cut("exactly sixteen!", 16), b"exactly sixteen!");
    assert_eq!(cut("", 16), b"");
}

#[test]
fn a_longer_text_is_cut_to_the_length() {
    assert_eq!(cut("0123456789abcdefXYZ", 16), b"0123456789abcdef");
    assert_eq!(cut(&"a".repeat(2000), 1024).len(), 1024);
    assert_eq!(cut(&"a".repeat(2000), 256).len(), 256);
}

#[test]
fn a_cut_never_splits_a_character_of_two_three_or_four_bytes() {
    // 15 one-byte characters, then one character of 4 bytes that starts at byte 15 and ends at 19.
    let four = format!("{}\u{1F600}", "a".repeat(15));
    assert_eq!(cut(&four, 16), "a".repeat(15).as_bytes());
    // The limit lies on the first, the second and the third byte of a 3-byte character.
    for start in [14, 13, 12] {
        let three = format!("{}\u{20AC}tail", "a".repeat(start));
        let kept = cut(&three, 16);
        assert!(std::str::from_utf8(&kept).is_ok(), "start {start}");
        assert!(kept.len() <= 16, "start {start}");
    }
    let two = format!("{}\u{e9}tail", "a".repeat(15));
    assert_eq!(
        cut(&two, 16),
        "a".repeat(15).as_bytes(),
        "a 2-byte character at the limit"
    );
    let on_the_edge = format!("{}\u{e9}tail", "a".repeat(14));
    assert_eq!(
        cut(&on_the_edge, 16),
        format!("{}\u{e9}", "a".repeat(14)).as_bytes()
    );
}

#[test]
fn a_character_that_ends_exactly_at_the_limit_is_kept() {
    let text = format!("{}\u{1F600}tail", "a".repeat(12));
    assert_eq!(
        cut(&text, 16),
        format!("{}\u{1F600}", "a".repeat(12)).as_bytes()
    );
}

#[test]
fn the_cut_buffer_has_the_length_of_the_cut_and_no_spare_room() {
    let kept = cut_preview("0123456789abcdefXYZ".as_bytes(), preview(16));
    assert_eq!((kept.len(), kept.capacity()), (16, 16));
}

#[test]
fn the_continuation_bytes_are_the_ones_from_80_to_bf() {
    assert!(is_continuation(0x80));
    assert!(is_continuation(0xBF));
    assert!(!is_continuation(0x7F));
    assert!(!is_continuation(0xC0));
    assert!(!is_continuation(b'a'));
}

fn orders(count: u8) -> Vec<Order> {
    (1..=count).map(|byte| [byte; 32]).collect()
}

#[test]
fn a_walk_of_cursors_covers_the_order_once_and_ends_with_none() {
    let mut revisions = Revisions::new(OWNER);
    let mut cursor = None;
    let mut positions = Vec::new();
    for _ in 0..5 {
        cursor = next_cursor(orders(5), (cursor, size(2)), &mut revisions).unwrap();
        match cursor {
            Some(next) => positions.push(next.position()),
            None => break,
        }
    }
    assert_eq!(positions, [2, 4]);
}

#[test]
fn a_page_as_large_as_the_list_has_no_cursor() {
    let mut revisions = Revisions::new(OWNER);
    let mut next = |order, rows| next_cursor(order, (None, size(rows)), &mut revisions).unwrap();
    assert_eq!(next(orders(3), 3), None);
    assert_eq!(next(orders(3), 16), None);
    assert_eq!(next(Vec::new(), 1), None);
    assert!(next(orders(3), 2).is_some());
}

#[test]
fn a_cursor_of_an_order_that_changed_is_refused() {
    let mut revisions = Revisions::new(OWNER);
    let cursor = next_cursor(orders(5), (None, size(2)), &mut revisions).unwrap();
    let mut moved = orders(5);
    moved.swap(0, 4);

    assert!(matches!(
        next_cursor(moved, (cursor, size(2)), &mut revisions),
        Err(HandleError::ConversationListChanged)
    ));
    assert!(
        matches!(
            next_cursor(orders(4), (cursor, size(2)), &mut revisions),
            Err(HandleError::ConversationListChanged)
        ),
        "a conversation fewer"
    );
}

#[test]
fn a_cursor_holds_while_the_order_does() {
    let mut revisions = Revisions::new(OWNER);
    let cursor = next_cursor(orders(5), (None, size(2)), &mut revisions).unwrap();

    let after = next_cursor(orders(5), (cursor, size(2)), &mut revisions).unwrap();

    assert_eq!(after.map(ConversationListCursor::position), Some(4));
}

#[test]
fn a_cursor_of_another_owner_thread_is_refused() {
    let cursor = next_cursor(orders(5), (None, size(2)), &mut Revisions::new(OWNER)).unwrap();

    assert!(matches!(
        next_cursor(orders(5), (cursor, size(2)), &mut Revisions::new(OWNER + 1)),
        Err(HandleError::ConversationListChanged)
    ));
}

fn gone() -> StoredDelivery {
    StoredDelivery::Copies {
        devices: 3,
        copies: vec![RowCopy {
            device: 1,
            copy: StoredCopy::Gone,
        }],
    }
}

#[test]
fn a_delivery_of_the_store_is_the_delivery_of_the_handle_with_its_devices() {
    let delivered = delivery_of(Ok(gone())).unwrap();

    assert_eq!(
        delivered,
        RowDelivery::Copies {
            devices: 3,
            copies: vec![DeviceDelivery::for_tests(1, CopyOfRow::Gone)]
        }
    );
    assert_eq!(
        delivery_of(Ok(StoredDelivery::Unknown)).unwrap(),
        RowDelivery::Unknown
    );
}

#[test]
fn the_error_of_one_message_is_its_own_error_of_the_handle() {
    let broken = StoreError::from(HistoryError::HistoryMalformed);

    assert!(matches!(delivery_of(Err(broken)), Err(HandleError::Sdk(_))));
}

#[test]
fn a_device_id_the_store_would_not_write_is_an_error_of_that_message() {
    let broken = StoredDelivery::Copies {
        devices: 1,
        copies: vec![RowCopy {
            device: 0,
            copy: StoredCopy::Gone,
        }],
    };

    assert!(matches!(delivery_of(Ok(broken)), Err(HandleError::Sdk(_))));
}

#[test]
fn a_stored_direction_is_shown_as_the_direction_of_the_same_name() {
    assert_eq!(
        HistoryDirection::of(Direction::Sent),
        HistoryDirection::Sent
    );
    assert_eq!(
        HistoryDirection::of(Direction::Received),
        HistoryDirection::Received
    );
}
