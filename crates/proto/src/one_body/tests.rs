// SPDX-License-Identifier: AGPL-3.0-only
//! The helper on its own, with bytes that no decoder can reach.

use super::{OneBodyError, check_one_body_field};

/// A complete one-byte tag of a length-delimited field (field 2).
const TAG: u8 = 0x12;

#[test]
fn an_empty_body_spanning_the_whole_message_passes() {
    assert_eq!(check_one_body_field(&[TAG, 0x00]), Ok(()));
}

#[test]
fn a_body_that_ends_with_the_bytes_passes_for_each_length_varint_width() {
    for body_len in [1_usize, 127, 128, 16_383, 16_384, 70_000] {
        let mut bytes = vec![TAG];
        let mut rest = body_len;
        loop {
            let low = u8::try_from(rest & 0x7F).unwrap();
            rest >>= 7;
            if rest == 0 {
                bytes.push(low);
                break;
            }
            bytes.push(low | 0x80);
        }
        bytes.extend(std::iter::repeat_n(0x55, body_len));
        assert_eq!(check_one_body_field(&bytes), Ok(()), "{body_len}");
    }
}

#[test]
fn one_byte_after_the_body_is_not_canonical() {
    assert_eq!(
        check_one_body_field(&[TAG, 0x01, 0xAA, 0x00]),
        Err(OneBodyError::NotCanonical)
    );
}

#[test]
fn a_second_body_after_the_first_is_not_canonical() {
    assert_eq!(
        check_one_body_field(&[TAG, 0x01, 0xAA, 0x0a, 0x01, 0xBB]),
        Err(OneBodyError::NotCanonical)
    );
}

#[test]
fn a_body_that_runs_one_byte_past_the_end_is_malformed() {
    assert_eq!(
        check_one_body_field(&[TAG, 0x03, 0xAA, 0xBB]),
        Err(OneBodyError::Malformed)
    );
}

#[test]
fn a_padded_length_varint_is_not_canonical_even_when_it_spans_the_bytes() {
    assert_eq!(
        check_one_body_field(&[TAG, 0x80, 0x00]),
        Err(OneBodyError::NotCanonical)
    );
    assert_eq!(
        check_one_body_field(&[TAG, 0x81, 0x00, 0xAA]),
        Err(OneBodyError::NotCanonical)
    );
}

#[test]
fn a_length_varint_that_does_not_end_is_malformed() {
    assert_eq!(check_one_body_field(&[TAG]), Err(OneBodyError::Malformed));
    assert_eq!(
        check_one_body_field(&[TAG, 0xff]),
        Err(OneBodyError::Malformed)
    );
    let mut eleven_bytes = vec![TAG];
    eleven_bytes.extend_from_slice(&[0x80; 10]);
    eleven_bytes.push(0x01);
    assert_eq!(
        check_one_body_field(&eleven_bytes),
        Err(OneBodyError::Malformed)
    );
}

#[test]
fn empty_bytes_are_malformed() {
    assert_eq!(check_one_body_field(&[]), Err(OneBodyError::Malformed));
}

#[test]
fn a_tenth_length_byte_over_bit_63_is_malformed() {
    let mut too_wide = vec![TAG];
    too_wide.extend_from_slice(&[0x80; 9]);
    too_wide.push(0x02);
    assert_eq!(
        check_one_body_field(&too_wide),
        Err(OneBodyError::Malformed)
    );
}

#[test]
fn a_tenth_length_byte_of_bit_63_is_a_length_no_message_can_have() {
    // Bit 63 alone: a valid 64-bit varint, a length that is past the end of
    // the bytes (or does not fit `usize` on a 32-bit target), so Malformed.
    let mut bit_63 = vec![TAG];
    bit_63.extend_from_slice(&[0x80; 9]);
    bit_63.push(0x01);
    assert_eq!(check_one_body_field(&bit_63), Err(OneBodyError::Malformed));
}

#[test]
fn a_length_that_overflows_the_end_arithmetic_is_malformed() {
    // u64::MAX >> 1 would overflow `1 + varint + length` in a 64-bit `usize`.
    let mut huge = vec![TAG];
    huge.extend_from_slice(&[0xff; 8]);
    huge.push(0xff);
    huge.push(0x01);
    assert_eq!(check_one_body_field(&huge), Err(OneBodyError::Malformed));
}

#[test]
fn a_first_byte_that_is_no_length_delimited_tag_is_malformed() {
    // 0x08: field 1, varint. 0x00: field number zero. 0x80: a multi-byte tag.
    // The rest is a well-formed empty body, so only the first byte is wrong.
    for first in [0x08_u8, 0x00, 0x80, 0x0b, 0x7b, 0xff] {
        assert_eq!(
            check_one_body_field(&[first, 0x00]),
            Err(OneBodyError::Malformed),
            "first byte {first:#04x}"
        );
    }
}

#[test]
fn every_one_byte_length_delimited_tag_of_fields_1_to_15_passes() {
    for field in 1_u8..=15 {
        assert_eq!(check_one_body_field(&[(field << 3) | 2, 0x00]), Ok(()));
    }
}
