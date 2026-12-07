// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::device::DeviceId;

use super::*;

fn owed() -> OwedAck {
    OwedAck::new(
        0x0102_0304_0506_0708,
        [0x5A; DEVICE_ADDRESS_HASH_LEN],
        DeviceId::new(7).unwrap(),
    )
}

/// Every value of `length` bytes that is a valid record with one byte changed, and every other
/// length, for the reader of a record that is `valid` long.
fn corruptions(valid: &[u8]) -> Vec<Vec<u8>> {
    let mut values = Vec::new();
    for length in 0..=valid.len() + 2 {
        if length != valid.len() {
            let mut value = valid.to_vec();
            value.resize(length, 0x01);
            values.push(value);
        }
    }
    values
}

#[test]
fn the_lengths_are_nine_forty_two_three_and_five() {
    assert_eq!(SHOWN_LEN, 9);
    assert_eq!(OWED_LEN, 42);
    assert_eq!(COUNT_LEN, 3);
    assert_eq!(TOTAL_LEN, 5);
}

#[test]
fn a_shown_entry_is_the_format_byte_and_the_first_seen_time_big_endian() {
    let value = encode_shown(0x0102_0304_0506_0708);
    assert_eq!(value, [0x01, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(decode_shown(&value), Ok(0x0102_0304_0506_0708));
    assert_eq!(decode_shown(&encode_shown(0)), Ok(0));
    assert_eq!(decode_shown(&encode_shown(u64::MAX)), Ok(u64::MAX));
}

#[test]
fn a_shown_entry_of_any_other_length_is_refused() {
    for value in corruptions(&encode_shown(9)) {
        assert_eq!(decode_shown(&value), Err(malformed()), "{value:?}");
    }
}

#[test]
fn a_shown_entry_of_any_other_format_byte_is_refused() {
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        let mut value = encode_shown(9);
        value[0] = format;
        assert_eq!(decode_shown(&value), Err(malformed()), "format {format}");
    }
}

#[test]
fn an_owed_entry_holds_the_time_the_key_hash_and_the_device_id_in_that_order() {
    let value = encode_owed(&owed());
    assert_eq!(value.len(), 42);
    assert_eq!(value[0], 0x01);
    assert_eq!(value[1..9], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(value[9..41], [0x5A; 32]);
    assert_eq!(value[41], 7);
    assert_eq!(decode_owed(&value), Ok(owed()));
}

#[test]
fn an_owed_entry_of_any_other_length_is_refused() {
    for value in corruptions(&encode_owed(&owed())) {
        assert_eq!(decode_owed(&value), Err(malformed()), "{value:?}");
    }
}

#[test]
fn an_owed_entry_of_any_other_format_byte_is_refused() {
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        let mut value = encode_owed(&owed());
        value[0] = format;
        assert_eq!(decode_owed(&value), Err(malformed()), "format {format}");
    }
}

#[test]
fn an_owed_entry_with_a_device_id_outside_one_to_one_hundred_twenty_seven_is_refused() {
    for device_id in [0_u8, 128, 200, 255] {
        let mut value = encode_owed(&owed());
        value[41] = device_id;
        assert_eq!(decode_owed(&value), Err(malformed()), "device {device_id}");
    }
    for device_id in [1_u8, 64, 127] {
        let mut value = encode_owed(&owed());
        value[41] = device_id;
        assert!(decode_owed(&value).is_ok(), "device {device_id}");
    }
}

#[test]
fn a_byte_flip_in_an_owed_entry_changes_what_it_reads_as_or_refuses_it() {
    let value = encode_owed(&owed());
    for at in 0..value.len() {
        let mut flipped = value;
        flipped[at] ^= 0x80;
        assert_ne!(decode_owed(&flipped), Ok(owed()), "byte {at}");
    }
}

#[test]
fn a_count_is_the_format_byte_and_a_two_byte_number() {
    assert_eq!(encode_count(1), Ok([0x01, 0, 1]));
    assert_eq!(encode_count(PER_SENDER_CAP), Ok([0x01, 0x10, 0x00]));
    assert_eq!(decode_count(&[0x01, 0x10, 0x00]), Ok(PER_SENDER_CAP));
    assert_eq!(decode_count(&[0x01, 0, 1]), Ok(1));
}

#[test]
fn a_count_of_zero_or_above_the_cap_is_refused_both_ways() {
    assert_eq!(encode_count(0), Err(malformed()));
    assert_eq!(encode_count(PER_SENDER_CAP + 1), Err(malformed()));
    assert_eq!(decode_count(&[0x01, 0, 0]), Err(malformed()));
    assert_eq!(decode_count(&[0x01, 0x10, 0x01]), Err(malformed()));
    assert_eq!(decode_count(&[0x01, 0xFF, 0xFF]), Err(malformed()));
}

#[test]
fn a_count_of_any_other_length_or_format_is_refused() {
    for value in corruptions(&[0x01, 0, 1]) {
        assert_eq!(decode_count(&value), Err(malformed()), "{value:?}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        assert_eq!(decode_count(&[format, 0, 1]), Err(malformed()), "{format}");
    }
}

#[test]
fn the_total_is_the_format_byte_and_a_four_byte_number() {
    assert_eq!(encode_total(1), Ok([0x01, 0, 0, 0, 1]));
    assert_eq!(encode_total(TOTAL_CAP), Ok([0x01, 0, 1, 0, 0]));
    assert_eq!(decode_total(&[0x01, 0, 1, 0, 0]), Ok(TOTAL_CAP));
    assert_eq!(decode_total(&[0x01, 0, 0, 0, 1]), Ok(1));
}

#[test]
fn a_total_of_zero_or_above_the_cap_is_refused_both_ways() {
    assert_eq!(encode_total(0), Err(malformed()));
    assert_eq!(encode_total(TOTAL_CAP + 1), Err(malformed()));
    assert_eq!(decode_total(&[0x01, 0, 0, 0, 0]), Err(malformed()));
    assert_eq!(decode_total(&[0x01, 0, 1, 0, 1]), Err(malformed()));
    assert_eq!(
        decode_total(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err(malformed())
    );
}

#[test]
fn a_total_of_any_other_length_or_format_is_refused() {
    for value in corruptions(&[0x01, 0, 0, 0, 1]) {
        assert_eq!(decode_total(&value), Err(malformed()), "{value:?}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        assert_eq!(
            decode_total(&[format, 0, 0, 0, 1]),
            Err(malformed()),
            "{format}"
        );
    }
}
