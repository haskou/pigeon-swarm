// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoding of the notices record (case D9 of the card): what the
//! encoder writes reads back, and every other shape is refused. Real device
//! keys, no double.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;

use super::codec::{Entry, decode, encode};
use super::{ContactError, MAX_REVOKED_KEYS, StoreError};

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactDeviceNoticesMalformed);

/// `count` entries with different real keys, in ascending key order.
fn ascending(count: usize) -> Vec<Entry> {
    let mut entries: Vec<Entry> = (0..count)
        .map(|index| Entry {
            device_id: DeviceId::new(u8::try_from(index % 127 + 1).unwrap()).unwrap(),
            key: DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
            raised_at_unix_seconds: 1_700_000_000 + index as u64,
        })
        .collect();
    entries.sort_by_key(|entry| entry.key.serialize());
    entries
}

#[test]
fn a_record_reads_back_as_it_was_written() {
    let entries = ascending(5);

    assert_eq!(decode(&encode(&entries)).unwrap(), entries);
}

#[test]
fn the_record_layout_is_format_count_then_id_key_and_time_per_entry() {
    let entries = ascending(2);

    let record = encode(&entries);

    assert_eq!(record.len(), 3 + 2 * 42);
    assert_eq!(&record[..3], &[0x01, 0x00, 0x02]);
    assert_eq!(record[3], entries[0].device_id.get());
    assert_eq!(&record[4..37], entries[0].key.serialize().as_slice());
    assert_eq!(
        &record[37..45],
        &entries[0].raised_at_unix_seconds.to_be_bytes()
    );
    assert_eq!(record[45], entries[1].device_id.get());
}

#[test]
fn another_format_byte_is_refused() {
    let mut record = encode(&ascending(1));
    record[0] = 0x02;

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn a_record_of_zero_entries_is_refused() {
    assert_eq!(decode(&[0x01, 0x00, 0x00]), Err(MALFORMED));
}

#[test]
fn a_record_shorter_than_its_header_is_refused() {
    assert_eq!(decode(&[]), Err(MALFORMED));
    assert_eq!(decode(&[0x01, 0x00]), Err(MALFORMED));
}

#[test]
fn a_record_at_the_cap_reads_and_one_over_the_cap_is_refused() {
    let at_cap = ascending(MAX_REVOKED_KEYS);
    assert_eq!(decode(&encode(&at_cap)).unwrap().len(), MAX_REVOKED_KEYS);

    // The writer never makes this record; the bytes are laid out by hand.
    let over = ascending(MAX_REVOKED_KEYS + 1);
    let mut record = encode(&over);
    record[1..3].copy_from_slice(&u16::try_from(over.len()).unwrap().to_be_bytes());

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn a_count_that_does_not_match_the_length_is_refused_before_any_entry_is_read() {
    let mut longer_count = encode(&ascending(2));
    longer_count[2] = 3;
    let mut shorter_count = encode(&ascending(2));
    shorter_count[2] = 1;

    assert_eq!(decode(&longer_count), Err(MALFORMED));
    assert_eq!(decode(&shorter_count), Err(MALFORMED));
}

#[test]
fn bytes_after_the_last_entry_are_refused() {
    let mut record = encode(&ascending(2));
    record.push(0);

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn keys_out_of_order_or_repeated_are_refused() {
    let mut entries = ascending(2);
    entries.reverse();
    let repeated = vec![entries[0].clone(), entries[0].clone()];

    assert_eq!(decode(&encode(&entries)), Err(MALFORMED));
    assert_eq!(decode(&encode(&repeated)), Err(MALFORMED));
}

#[test]
fn a_device_id_outside_the_valid_range_is_refused() {
    for bad_id in [0, 128, 255] {
        let mut record = encode(&ascending(1));
        record[3] = bad_id;

        assert_eq!(decode(&record), Err(MALFORMED), "id {bad_id}");
    }
}

#[test]
fn a_key_of_the_wrong_type_byte_is_refused() {
    let mut record = encode(&ascending(1));
    // The key starts after the id; its first byte is the type byte 0x05.
    record[4] = 0x00;

    assert_eq!(decode(&record), Err(MALFORMED));
}

/// The key of the first entry sits at `4..37` of a one-entry record: the type
/// byte, then the little-endian `u` coordinate (so its bit 255 is the top bit of
/// byte 36).
const KEY_AT: std::ops::Range<usize> = 4..37;

#[test]
fn a_key_with_bit_255_set_is_refused_although_its_type_byte_is_right() {
    let mut record = encode(&ascending(1));
    record[36] |= 0x80;

    assert_eq!(record[4], 0x05);
    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn a_key_whose_coordinate_is_not_below_the_field_prime_is_refused() {
    // 2^255 - 19 (the prime p) and p + 1, which reduce to 0 and 1: bit 255 is
    // clear, so only `u < p` rejects them.
    for low_byte in [0xED_u8, 0xEE] {
        let mut record = encode(&ascending(1));
        let mut coordinate = [0xFF_u8; 32];
        coordinate[0] = low_byte;
        coordinate[31] = 0x7F;
        record[KEY_AT.start + 1..KEY_AT.end].copy_from_slice(&coordinate);

        assert_eq!(record[4], 0x05);
        assert_eq!(
            decode(&record),
            Err(MALFORMED),
            "u = p + {}",
            low_byte - 0xED
        );
    }
}
