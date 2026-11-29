// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoding of the notices record: what the encoder writes reads back, and every
//! other shape is refused. Real device keys, no double.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;

use super::codec::{Aggregate, Entry, MAX_ENTRIES, Notices, decode, encode};
use super::{ContactError, MAX_REVOKED_KEYS, StoreError};

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactDeviceNoticesMalformed);

/// Bytes of one notice that names a device: subject, id, key and time.
const DEVICE_ENTRY: usize = 43;
/// Bytes of the aggregate: subject, count and time.
const AGGREGATE_ENTRY: usize = 13;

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

/// `count` device notices and no aggregate.
fn devices(count: usize) -> Notices {
    Notices {
        devices: ascending(count),
        aggregate: None,
    }
}

/// `count` device notices and the aggregate of `removed`.
fn with_aggregate(count: usize, removed: u32) -> Notices {
    Notices {
        devices: ascending(count),
        aggregate: Some(Aggregate {
            count: removed,
            raised_at_unix_seconds: 1_800_000_000,
        }),
    }
}

/// The aggregate entry of `removed` as the encoder lays it out.
fn aggregate_bytes(removed: u32) -> Vec<u8> {
    let mut bytes = vec![0x02];
    bytes.extend_from_slice(&removed.to_be_bytes());
    bytes.extend_from_slice(&1_800_000_000_u64.to_be_bytes());
    bytes
}

/// `record` with its count field set to `count`.
fn counted(mut record: Vec<u8>, count: usize) -> Vec<u8> {
    record[1..3].copy_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
    record
}

#[test]
fn a_record_reads_back_as_it_was_written() {
    for notices in [devices(5), with_aggregate(5, 7), with_aggregate(0, 1)] {
        assert_eq!(decode(&encode(&notices)).unwrap(), notices);
    }
}

#[test]
fn the_record_layout_is_format_count_then_subject_id_key_and_time_then_the_aggregate() {
    let notices = with_aggregate(2, 0x0102_0304);
    let first = &notices.devices[0];

    let record = encode(&notices);

    assert_eq!(record.len(), 3 + 2 * DEVICE_ENTRY + AGGREGATE_ENTRY);
    assert_eq!(&record[..3], &[0x02, 0x00, 0x03]);
    assert_eq!(&record[3..5], &[0x01, first.device_id.get()]);
    assert_eq!(&record[5..38], first.key.serialize().as_slice());
    assert_eq!(&record[38..46], &first.raised_at_unix_seconds.to_be_bytes());
    assert_eq!(record[46], 0x01);
    assert_eq!(&record[89..], aggregate_bytes(0x0102_0304).as_slice());
}

#[test]
fn another_format_byte_is_refused() {
    for format in [0x00, 0x01, 0x03] {
        let mut record = encode(&devices(1));
        record[0] = format;

        assert_eq!(decode(&record), Err(MALFORMED), "format {format}");
    }
}

#[test]
fn a_record_of_zero_entries_is_refused() {
    assert_eq!(decode(&[0x02, 0x00, 0x00]), Err(MALFORMED));
}

#[test]
fn a_record_shorter_than_its_header_is_refused() {
    assert_eq!(decode(&[]), Err(MALFORMED));
    assert_eq!(decode(&[0x02, 0x00]), Err(MALFORMED));
}

#[test]
fn a_record_at_the_cap_reads_and_one_over_the_cap_is_refused() {
    let full = with_aggregate(MAX_REVOKED_KEYS, 3);
    assert_eq!(MAX_ENTRIES, MAX_REVOKED_KEYS + 1);
    assert_eq!(decode(&encode(&full)).unwrap(), full);

    // The writer never makes these records; the counts are set by hand.
    let mut over = encode(&with_aggregate(MAX_REVOKED_KEYS + 1, 3));
    over = counted(over, MAX_ENTRIES + 1);
    let devices_over = counted(encode(&devices(MAX_REVOKED_KEYS + 1)), MAX_REVOKED_KEYS + 1);

    assert_eq!(decode(&over), Err(MALFORMED), "1 026 entries");
    assert_eq!(
        decode(&devices_over),
        Err(MALFORMED),
        "1 025 device notices"
    );
}

#[test]
fn a_count_that_does_not_match_the_length_is_refused_before_any_entry_is_read() {
    for notices in [devices(2), with_aggregate(2, 1)] {
        let longer_count = counted(encode(&notices), 4);
        let shorter_count = counted(
            encode(&notices),
            2 - usize::from(notices.aggregate.is_none()),
        );

        assert_eq!(decode(&longer_count), Err(MALFORMED));
        assert_eq!(decode(&shorter_count), Err(MALFORMED));
    }
}

#[test]
fn bytes_after_the_last_entry_are_refused() {
    for notices in [devices(2), with_aggregate(2, 1)] {
        let mut record = encode(&notices);
        record.push(0);

        assert_eq!(decode(&record), Err(MALFORMED));
    }
}

#[test]
fn an_aggregate_with_a_count_of_zero_is_refused() {
    let record = encode(&with_aggregate(1, 0));

    assert_eq!(decode(&record), Err(MALFORMED));
    assert!(decode(&encode(&with_aggregate(1, 1))).is_ok(), "1 reads");
}

#[test]
fn a_second_aggregate_is_refused() {
    let mut record = counted(encode(&with_aggregate(1, 2)), 3);
    record.extend_from_slice(&aggregate_bytes(5));

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn an_aggregate_that_is_not_last_is_refused() {
    let last = encode(&with_aggregate(1, 2));
    // The same entries with the aggregate first.
    let mut first = last[..3].to_vec();
    first.extend_from_slice(&last[3 + DEVICE_ENTRY..]);
    first.extend_from_slice(&last[3..3 + DEVICE_ENTRY]);

    assert!(decode(&last).is_ok());
    assert_eq!(decode(&first), Err(MALFORMED));
}

#[test]
fn another_subject_byte_is_refused() {
    for subject in [0x00, 0x03, 0xFF] {
        let mut device = encode(&devices(1));
        device[3] = subject;
        let mut aggregate = encode(&with_aggregate(0, 1));
        aggregate[3] = subject;

        assert_eq!(decode(&device), Err(MALFORMED), "device {subject}");
        assert_eq!(decode(&aggregate), Err(MALFORMED), "aggregate {subject}");
    }
    // Each subject byte in the place of the other.
    let mut device = encode(&devices(1));
    device[3] = 0x02;
    let mut aggregate = encode(&with_aggregate(0, 1));
    aggregate[3] = 0x01;

    assert_eq!(decode(&device), Err(MALFORMED));
    assert_eq!(decode(&aggregate), Err(MALFORMED));
}

#[test]
fn keys_out_of_order_or_repeated_are_refused() {
    let mut entries = ascending(2);
    entries.reverse();
    let repeated = vec![entries[0].clone(), entries[0].clone()];

    for out_of_order in [entries, repeated] {
        let notices = Notices {
            devices: out_of_order,
            aggregate: None,
        };
        assert_eq!(decode(&encode(&notices)), Err(MALFORMED));
    }
}

#[test]
fn a_device_id_outside_the_valid_range_is_refused() {
    for bad_id in [0, 128, 255] {
        let mut record = encode(&devices(1));
        record[4] = bad_id;

        assert_eq!(decode(&record), Err(MALFORMED), "id {bad_id}");
    }
}

/// The key of the first entry sits at `5..38` of a record: the type byte,
/// then the little-endian `u` coordinate (so its bit 255 is the top bit of
/// byte 37).
const KEY_AT: std::ops::Range<usize> = 5..38;

#[test]
fn a_key_of_the_wrong_type_byte_is_refused() {
    let mut record = encode(&devices(1));
    record[KEY_AT.start] = 0x00;

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn a_key_with_bit_255_set_is_refused_although_its_type_byte_is_right() {
    let mut record = encode(&devices(1));
    record[KEY_AT.end - 1] |= 0x80;

    assert_eq!(record[KEY_AT.start], 0x05);
    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn a_key_whose_coordinate_is_not_below_the_field_prime_is_refused() {
    // 2^255 - 19 (the prime p) and p + 1, which reduce to 0 and 1: bit 255 is
    // clear, so only `u < p` rejects them.
    for low_byte in [0xED_u8, 0xEE] {
        let mut record = encode(&devices(1));
        let mut coordinate = [0xFF_u8; 32];
        coordinate[0] = low_byte;
        coordinate[31] = 0x7F;
        record[KEY_AT.start + 1..KEY_AT.end].copy_from_slice(&coordinate);

        assert_eq!(record[KEY_AT.start], 0x05);
        assert_eq!(
            decode(&record),
            Err(MALFORMED),
            "u = p + {}",
            low_byte - 0xED
        );
    }
}
