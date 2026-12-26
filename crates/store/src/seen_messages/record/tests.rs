// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::device::DeviceId;

use super::*;

fn owed() -> OwedAck {
    OwedAck::new(
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        [0x5A; DEVICE_ADDRESS_HASH_LEN],
        DeviceId::new(7).unwrap(),
        vec![0xAB, 0xCD],
    )
}

/// The value of [`owed`].
fn owed_value() -> Vec<u8> {
    encode_owed(&owed()).unwrap()
}

/// An owed entry with a network id of `length` bytes.
fn owed_in(length: usize) -> OwedAck {
    OwedAck::new(1, 2, [3; 32], DeviceId::new(4).unwrap(), vec![5; length])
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
fn the_fixed_lengths_are_seventeen_three_five_and_nine() {
    assert_eq!(SHOWN_LEN, 17);
    assert_eq!(COUNT_LEN, 3);
    assert_eq!(TOTAL_LEN, 5);
    assert_eq!(MARK_LEN, 9);
    assert_eq!(MARK_COUNT_LEN, 5);
}

fn times(first_seen: u64, sender_time_ms: u64) -> Times {
    Times {
        first_seen,
        sender_time_ms,
    }
}

#[test]
fn a_shown_entry_is_format_two_the_first_seen_time_and_the_sender_time_big_endian() {
    let value = encode_shown(times(0x0102_0304_0506_0708, 0x1112_1314_1516_1718));
    assert_eq!(
        value,
        [
            0x02, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
        ]
    );
    assert_eq!(
        decode_shown(&value),
        Ok(times(0x0102_0304_0506_0708, 0x1112_1314_1516_1718))
    );
    assert_eq!(decode_shown(&encode_shown(times(0, 0))), Ok(times(0, 0)));
    assert_eq!(
        decode_shown(&encode_shown(times(u64::MAX, u64::MAX))),
        Ok(times(u64::MAX, u64::MAX))
    );
}

#[test]
fn a_shown_entry_of_any_other_length_is_refused() {
    for value in corruptions(&encode_shown(times(9, 9))) {
        assert_eq!(decode_shown(&value), Err(malformed()), "{value:?}");
    }
}

#[test]
fn a_shown_entry_of_any_other_format_byte_is_refused() {
    for format in (0..=u8::MAX).filter(|format| *format != 0x02) {
        let mut value = encode_shown(times(9, 9));
        value[0] = format;
        assert_eq!(decode_shown(&value), Err(malformed()), "format {format}");
    }
}

#[test]
fn a_shown_entry_of_the_first_format_is_no_entry() {
    let mut first_format = [0x01; 9];
    first_format[1..].copy_from_slice(&9_u64.to_be_bytes());
    assert_eq!(decode_shown(&first_format), Err(malformed()));
}

#[test]
fn an_owed_entry_holds_the_times_the_key_hash_the_device_id_and_the_network_in_that_order() {
    let value = owed_value();
    assert_eq!(value.len(), 53);
    assert_eq!(value[0], 0x03);
    assert_eq!(value[1..9], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        value[9..17],
        [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
    );
    assert_eq!(value[17..49], [0x5A; 32]);
    assert_eq!(value[49..], [7, 2, 0xAB, 0xCD]);
    assert_eq!(decode_owed(&value), Ok(owed()));
}

#[test]
fn an_owed_entry_holds_a_network_id_of_one_to_two_hundred_fifty_five_bytes() {
    for length in [1, 255] {
        let owed = owed_in(length);
        let value = encode_owed(&owed).unwrap();
        assert_eq!(value.len(), 51 + length);
        assert_eq!(decode_owed(&value), Ok(owed));
    }
    for length in [0, 256] {
        assert_eq!(encode_owed(&owed_in(length)), Err(malformed()), "{length}");
    }
}

#[test]
fn an_owed_entry_of_any_other_length_is_refused() {
    for value in corruptions(&owed_value()) {
        assert_eq!(decode_owed(&value), Err(malformed()), "{value:?}");
    }
}

#[test]
fn an_owed_entry_with_no_network_is_refused() {
    let mut value = owed_value();
    value.truncate(50);
    assert_eq!(decode_owed(&value), Err(malformed()), "no length byte");
    value.push(0);
    assert_eq!(decode_owed(&value), Err(malformed()), "an empty id");
}

#[test]
fn an_owed_entry_of_any_other_format_byte_is_refused() {
    for format in (0..=u8::MAX).filter(|format| *format != 0x03) {
        let mut value = owed_value();
        value[0] = format;
        assert_eq!(decode_owed(&value), Err(malformed()), "format {format}");
    }
}

#[test]
fn an_owed_entry_with_a_device_id_outside_one_to_one_hundred_twenty_seven_is_refused() {
    for device_id in [0_u8, 128, 200, 255] {
        let mut value = owed_value();
        value[49] = device_id;
        assert_eq!(decode_owed(&value), Err(malformed()), "device {device_id}");
    }
    for device_id in [1_u8, 64, 127] {
        let mut value = owed_value();
        value[49] = device_id;
        assert!(decode_owed(&value).is_ok(), "device {device_id}");
    }
}

#[test]
fn a_byte_flip_in_an_owed_entry_changes_what_it_reads_as_or_refuses_it() {
    let value = owed_value();
    for at in 0..value.len() {
        let mut flipped = value.clone();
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

#[test]
fn a_mark_is_the_format_byte_and_the_time_big_endian_and_never_zero() {
    assert_eq!(
        encode_mark(0x0102_0304_0506_0708),
        Ok([0x01, 1, 2, 3, 4, 5, 6, 7, 8])
    );
    assert_eq!(
        decode_mark(&[0x01, 1, 2, 3, 4, 5, 6, 7, 8]),
        Ok(0x0102_0304_0506_0708)
    );
    assert_eq!(decode_mark(&encode_mark(1).unwrap()), Ok(1));
    assert_eq!(decode_mark(&encode_mark(u64::MAX).unwrap()), Ok(u64::MAX));
    assert_eq!(encode_mark(0), Err(malformed()));
    assert_eq!(
        decode_mark(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(malformed())
    );
}

#[test]
fn a_mark_of_any_other_length_or_format_is_refused() {
    let valid = encode_mark(9).unwrap();
    for value in corruptions(&valid) {
        assert_eq!(decode_mark(&value), Err(malformed()), "{value:?}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        let mut value = valid;
        value[0] = format;
        assert_eq!(decode_mark(&value), Err(malformed()), "format {format}");
    }
}

#[test]
fn the_count_of_the_watermarks_is_the_format_byte_and_a_four_byte_number_up_to_the_cap() {
    assert_eq!(encode_mark_count(1), Ok([0x01, 0, 0, 0, 1]));
    assert_eq!(encode_mark_count(WATERMARK_CAP), Ok([0x01, 0, 1, 0, 0]));
    assert_eq!(decode_mark_count(&[0x01, 0, 1, 0, 0]), Ok(WATERMARK_CAP));
    assert_eq!(encode_mark_count(0), Err(malformed()));
    assert_eq!(encode_mark_count(WATERMARK_CAP + 1), Err(malformed()));
    assert_eq!(decode_mark_count(&[0x01, 0, 0, 0, 0]), Err(malformed()));
    assert_eq!(decode_mark_count(&[0x01, 0, 1, 0, 1]), Err(malformed()));
    for value in corruptions(&[0x01, 0, 0, 0, 1]) {
        assert_eq!(decode_mark_count(&value), Err(malformed()), "{value:?}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        assert_eq!(
            decode_mark_count(&[format, 0, 0, 0, 1]),
            Err(malformed()),
            "{format}"
        );
    }
}
