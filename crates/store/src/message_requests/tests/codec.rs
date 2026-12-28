// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical form of the head: one value has one encoding, and every other byte string is
//! refused as malformed, never read as "no request". The list of base keys is in
//! `seen_base_keys/list/tests/codec.rs`.

use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{HEAD_LEN, RequestHead};

fn is_malformed<T: std::fmt::Debug>(result: Result<T, StoreError>) -> bool {
    matches!(
        result.map(drop),
        Err(StoreError::MessageRequest(
            MessageRequestError::RequestMalformed
        ))
    )
}

#[test]
fn a_head_is_ten_bytes_and_reads_back_what_was_written() {
    let head = RequestHead::new(0x0102_0304_0506_0708, true);
    let bytes = head.encode();
    assert_eq!(bytes.len(), HEAD_LEN);
    assert_eq!(bytes, [1, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
    assert_eq!(RequestHead::decode(&bytes).unwrap(), head);
    let plain = RequestHead::new(0, false).encode();
    assert_eq!(plain, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!RequestHead::decode(&plain).unwrap().tombstone_removed());
}

#[test]
fn the_two_flags_of_a_head_are_one_bit_each_and_each_value_reads_back() {
    for (flags, tombstone_removed, text_not_kept) in [
        (0, false, false),
        (1, true, false),
        (2, false, true),
        (3, true, true),
    ] {
        let head = RequestHead::new(5, tombstone_removed);
        let head = if text_not_kept {
            head.with_text_not_kept()
        } else {
            head
        };
        let bytes = head.encode();
        assert_eq!(bytes, [1, 0, 0, 0, 0, 0, 0, 0, 5, flags]);
        let read = RequestHead::decode(&bytes).unwrap();
        assert_eq!(read, head);
        assert_eq!(read.first_seen(), 5);
        assert_eq!(read.tombstone_removed(), tombstone_removed, "{flags}");
        assert_eq!(read.text_not_kept(), text_not_kept, "{flags}");
    }
}

#[test]
fn a_head_of_another_length_format_or_flag_is_malformed() {
    let good = RequestHead::new(5, false).encode();
    assert!(is_malformed(RequestHead::decode(&[])));
    assert!(is_malformed(RequestHead::decode(&good[..HEAD_LEN - 1])));
    let mut longer = good.clone();
    longer.push(0);
    assert!(is_malformed(RequestHead::decode(&longer)));
    for format in [0, 2, 0xFF] {
        let mut other = good.clone();
        other[0] = format;
        assert!(is_malformed(RequestHead::decode(&other)), "format {format}");
    }
    for flag in 4..=0xFF {
        let mut other = good.clone();
        other[HEAD_LEN - 1] = flag;
        assert!(is_malformed(RequestHead::decode(&other)), "flag {flag}");
    }
}
