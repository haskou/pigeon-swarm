// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical form of a list: the writer's bytes read back at one entry and at the full count,
//! and every other form refused whole, never read as "no list".

use super::super::{KeyList, decode_list, encode_list};
use super::*;
use crate::error::SessionError;

const MALFORMED: StoreError = StoreError::Session(SessionError::BaseKeyListMalformed);

fn list_of(entries: &[BaseKeyEntry]) -> KeyList {
    entries
        .iter()
        .fold(KeyList::default(), |list, entry| list.with(*entry))
}

/// The entries `1..=count` spread over as many pairs as 254 fills need, ascending.
fn many(count: usize) -> Vec<BaseKeyEntry> {
    let mut all = entries(PAIR, 1..=254);
    all.extend(entries((8, 9), 1..=254));
    all.truncate(count);
    all
}

#[test]
fn the_writer_bytes_of_one_entry_read_back_and_follow_the_layout() {
    let one = [entry(PAIR, 3)];

    let bytes = encode_list(&list_of(&one)).unwrap();

    assert_eq!(bytes, layout(&one));
    assert_eq!(bytes.len(), 2 + 41);
    assert_eq!(decode_list(&bytes).unwrap(), list_of(&one));
}

#[test]
fn the_writer_bytes_of_two_hundred_fifty_four_entries_read_back_and_follow_the_layout() {
    let full = many(254);

    let bytes = encode_list(&list_of(&full)).unwrap();

    assert_eq!(bytes, layout(&full));
    assert_eq!(bytes.len(), 2 + 41 * 254);
    assert_eq!(decode_list(&bytes).unwrap().len(), 254);
    assert_eq!(decode_list(&bytes).unwrap(), list_of(&full));
}

#[test]
fn the_writer_refuses_an_empty_list_and_one_over_the_count_byte() {
    assert_eq!(encode_list(&KeyList::default()), Err(MALFORMED));
    assert_eq!(encode_list(&list_of(&many(255))), Err(MALFORMED));
}

#[test]
fn a_count_of_zero_is_malformed() {
    assert_eq!(decode_list(&[0x01, 0]), Err(MALFORMED));
}

#[test]
fn a_count_of_two_hundred_fifty_five_is_malformed() {
    let bytes = layout(&many(255));
    assert_eq!(bytes[1], 255);

    assert_eq!(decode_list(&bytes), Err(MALFORMED));
}

#[test]
fn a_length_that_is_not_two_plus_forty_one_per_entry_is_malformed() {
    let bytes = layout(&many(2));
    let short = &bytes[..bytes.len() - 1];
    let mut long = bytes.clone();
    long.push(0);
    let mut three_behind_a_count_of_two = layout(&many(3));
    three_behind_a_count_of_two[1] = 2;

    assert_eq!(decode_list(short), Err(MALFORMED));
    assert_eq!(decode_list(&long), Err(MALFORMED));
    assert_eq!(decode_list(&three_behind_a_count_of_two), Err(MALFORMED));
    assert_eq!(decode_list(&[0x01]), Err(MALFORMED));
    assert_eq!(decode_list(&[]), Err(MALFORMED));
}

#[test]
fn entries_out_of_order_are_malformed() {
    let descending = [entry(PAIR, 2), entry(PAIR, 1)];
    let pairs_out_of_order = [entry((8, 9), 1), entry(PAIR, 2)];

    assert_eq!(decode_list(&layout(&descending)), Err(MALFORMED));
    assert_eq!(decode_list(&layout(&pairs_out_of_order)), Err(MALFORMED));
}

#[test]
fn a_repeated_entry_is_malformed() {
    let repeated = [entry(PAIR, 1), entry(PAIR, 1)];

    assert_eq!(decode_list(&layout(&repeated)), Err(MALFORMED));
}

#[test]
fn another_format_byte_is_malformed() {
    for format in [0x00, 0x02, 0xFF] {
        let mut bytes = layout(&many(1));
        bytes[0] = format;
        assert_eq!(decode_list(&bytes), Err(MALFORMED), "format {format}");
    }
}

#[test]
fn a_base_key_without_the_curve_type_byte_is_malformed() {
    let mut bytes = layout(&many(1));
    bytes[2 + 8] = 0x06;

    assert_eq!(decode_list(&bytes), Err(MALFORMED));
}

#[test]
fn a_list_with_a_base_key_without_the_curve_type_byte_is_never_written() {
    let mut untyped = [5; BASE_KEY_BYTES];
    untyped[0] = 0x06;
    let list = list_of(&[entry(PAIR, 1), BaseKeyEntry::new_for_a_test(8, 10, untyped)]);

    assert_eq!(encode_list(&list), Err(MALFORMED));
}

#[test]
fn the_entries_of_a_list_are_kept_in_order_and_once() {
    let list = list_of(&[
        entry(PAIR, 9),
        entry(PAIR, 2),
        entry(PAIR, 9),
        entry(PAIR, 5),
    ]);

    assert_eq!(
        list.entries(),
        [entry(PAIR, 2), entry(PAIR, 5), entry(PAIR, 9)]
    );
    assert_eq!(list.len(), 3);
    assert!(!list.is_empty());
    assert!(KeyList::default().is_empty());
}

#[test]
fn the_order_of_the_entries_is_the_order_of_their_stored_bytes() {
    let low_id = BaseKeyEntry::new_for_a_test(1, 0xFFFF_FFFF, [5; 33]);
    let high_id = BaseKeyEntry::new_for_a_test(2, 0, [5; 33]);

    let bytes = encode_list(&list_of(&[high_id, low_id])).unwrap();

    assert_eq!(&bytes[2..6], 1_u32.to_be_bytes());
    assert_eq!(decode_list(&bytes).unwrap().entries(), [low_id, high_id]);
}
