// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoding of the notices record: what the encoder writes reads back, and every
//! other shape is refused. Real device keys, no double.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mothers::device_auth_public_key;

use super::codec::{Aggregate, Entry, MAX_ENTRIES, Notices, decode, encode};
use super::{ContactError, MAX_REVOKED_KEYS, StoreError};

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactDeviceNoticesMalformed);

/// Bytes of one notice that names a device: subject, id, key and time.
const DEVICE_ENTRY: usize = 43;
/// Bytes of an aggregate: subject, count and time.
const AGGREGATE_ENTRY: usize = 13;

/// `count` entries with different real keys, in ascending key order.
fn ascending(count: usize) -> Vec<Entry> {
    let mut entries: Vec<Entry> = (0..count)
        .map(|index| Entry {
            device_id: DeviceId::new(u8::try_from(index % 127 + 1).unwrap()).unwrap(),
            key: device_auth_public_key(),
            raised_at_unix_seconds: 1_700_000_000 + index as u64,
        })
        .collect();
    entries.sort_by_key(|entry| entry.key.serialize());
    entries
}

/// The aggregate of `count` devices.
fn aggregate(count: u32) -> Aggregate {
    Aggregate {
        count,
        raised_at_unix_seconds: 1_800_000_000,
    }
}

/// `count` device notices and no aggregate.
fn devices(count: usize) -> Notices {
    Notices {
        devices: ascending(count),
        ..Notices::default()
    }
}

/// `count` device notices and the aggregate of `removed` devices.
fn with_removed(count: usize, removed: u32) -> Notices {
    Notices {
        removed: Some(aggregate(removed)),
        ..devices(count)
    }
}

/// `count` device notices and the aggregate of `added` devices.
fn with_added(count: usize, added: u32) -> Notices {
    Notices {
        added: Some(aggregate(added)),
        ..devices(count)
    }
}

/// `count` device notices and both aggregates.
fn with_both(count: usize, removed: u32, added: u32) -> Notices {
    Notices {
        added: Some(aggregate(added)),
        ..with_removed(count, removed)
    }
}

/// The entry of an aggregate of `count` devices as the encoder lays it out after `subject`.
fn aggregate_bytes(subject: u8, count: u32) -> Vec<u8> {
    let mut bytes = vec![subject];
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&1_800_000_000_u64.to_be_bytes());
    bytes
}

/// A record of one device notice and the entries `aggregates`, as they are.
fn one_device_then(aggregates: &[Vec<u8>]) -> Vec<u8> {
    let mut record = counted(encode(&devices(1)), 1 + aggregates.len());
    record.extend(aggregates.concat());
    record
}

/// `record` with its count field set to `count`.
fn counted(mut record: Vec<u8>, count: usize) -> Vec<u8> {
    record[1..3].copy_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
    record
}

#[test]
fn every_shape_of_a_record_reads_back_as_it_was_written() {
    for notices in [
        devices(5),
        with_removed(5, 7),
        with_removed(0, 1),
        with_added(5, 7),
        with_added(0, 1),
        with_both(5, 7, 9),
        with_both(0, 1, 2),
    ] {
        assert_eq!(decode(&encode(&notices)).unwrap(), notices);
    }
}

#[test]
fn the_record_layout_is_format_count_the_named_devices_the_removed_count_and_the_added_one() {
    let notices = with_both(2, 0x0102_0304, 0x0506_0708);
    let first = &notices.devices[0];

    let record = encode(&notices);

    assert_eq!(record.len(), 3 + 2 * DEVICE_ENTRY + 2 * AGGREGATE_ENTRY);
    assert_eq!(&record[..3], &[0x03, 0x00, 0x04]);
    assert_eq!(&record[3..5], &[0x01, first.device_id.get()]);
    assert_eq!(&record[5..38], first.key.serialize().as_slice());
    assert_eq!(&record[38..46], &first.raised_at_unix_seconds.to_be_bytes());
    assert_eq!(record[46], 0x01);
    assert_eq!(&record[89..102], aggregate_bytes(0x02, 0x0102_0304));
    assert_eq!(&record[102..], aggregate_bytes(0x03, 0x0506_0708));
}

#[test]
fn another_format_byte_is_refused() {
    for format in [0x00, 0x01, 0x02, 0x04] {
        let mut record = encode(&devices(1));
        record[0] = format;

        assert_eq!(decode(&record), Err(MALFORMED), "format {format}");
    }
}

#[test]
fn a_record_of_zero_entries_is_refused() {
    assert_eq!(decode(&[0x03, 0x00, 0x00]), Err(MALFORMED));
}

#[test]
fn a_record_shorter_than_its_header_is_refused() {
    assert_eq!(decode(&[]), Err(MALFORMED));
    assert_eq!(decode(&[0x03, 0x00]), Err(MALFORMED));
}

#[test]
fn the_largest_record_has_44_061_bytes_and_one_entry_more_is_refused() {
    let full = with_both(MAX_REVOKED_KEYS, 3, 5);
    let record = encode(&full);
    assert_eq!(MAX_ENTRIES, MAX_REVOKED_KEYS + 2);
    assert_eq!(record.len(), 44_061);
    assert_eq!(decode(&record).unwrap(), full);

    // The writer never makes these records: each names one device too many.
    for (over, what) in [
        (with_both(MAX_REVOKED_KEYS + 1, 3, 5), "1 027 entries"),
        (with_removed(MAX_REVOKED_KEYS + 1, 3), "1 026 entries"),
        (with_added(MAX_REVOKED_KEYS + 1, 5), "1 026 entries, added"),
        (devices(MAX_REVOKED_KEYS + 1), "1 025 entries"),
    ] {
        assert_eq!(decode(&encode(&over)), Err(MALFORMED), "{what}");
    }
}

#[test]
fn a_count_that_does_not_match_the_length_is_refused_before_any_entry_is_read() {
    for (notices, count) in [
        (devices(2), 2),
        (with_removed(2, 1), 3),
        (with_added(2, 1), 3),
        (with_both(2, 1, 1), 4),
    ] {
        assert!(decode(&encode(&notices)).is_ok(), "control");
        for wrong in [count - 1, count + 1] {
            let record = counted(encode(&notices), wrong);

            assert_eq!(decode(&record), Err(MALFORMED), "{count} as {wrong}");
        }
    }
}

#[test]
fn bytes_after_the_last_entry_are_refused() {
    for notices in [
        devices(2),
        with_removed(2, 1),
        with_added(2, 1),
        with_both(2, 1, 1),
    ] {
        let mut record = encode(&notices);
        record.push(0);

        assert_eq!(decode(&record), Err(MALFORMED));
    }
}

#[test]
fn an_aggregate_with_a_count_of_zero_is_refused() {
    for zero in [
        with_removed(1, 0),
        with_added(1, 0),
        with_both(1, 0, 1),
        with_both(1, 1, 0),
    ] {
        assert_eq!(decode(&encode(&zero)), Err(MALFORMED));
    }
    assert!(decode(&encode(&with_both(1, 1, 1))).is_ok(), "1 reads");
}

#[test]
fn a_second_aggregate_of_one_kind_is_refused() {
    let (removed, added) = (aggregate_bytes(0x02, 2), aggregate_bytes(0x03, 5));
    let both = one_device_then(&[removed.clone(), added.clone()]);
    assert!(decode(&both).is_ok(), "control");

    for twice in [removed, added] {
        let record = one_device_then(&[twice.clone(), twice]);

        assert_eq!(decode(&record), Err(MALFORMED));
    }
}

#[test]
fn three_aggregates_are_refused() {
    let (removed, added) = (aggregate_bytes(0x02, 2), aggregate_bytes(0x03, 5));

    let record = one_device_then(&[removed, added.clone(), added]);

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn the_added_devices_are_last() {
    let (removed, added) = (aggregate_bytes(0x02, 2), aggregate_bytes(0x03, 5));

    let record = one_device_then(&[added, removed]);

    assert_eq!(decode(&record), Err(MALFORMED));
}

#[test]
fn an_aggregate_before_a_device_notice_is_refused() {
    for last in [with_removed(1, 2), with_added(1, 2)] {
        let last = encode(&last);
        let mut first = last[..3].to_vec();
        first.extend_from_slice(&last[3 + DEVICE_ENTRY..]);
        first.extend_from_slice(&last[3..3 + DEVICE_ENTRY]);

        assert!(decode(&last).is_ok());
        assert_eq!(decode(&first), Err(MALFORMED));
    }
}

#[test]
fn another_subject_byte_is_refused() {
    for subject in [0x00, 0x02, 0x03, 0x04, 0xFF] {
        let mut device = encode(&devices(1));
        device[3] = subject;

        assert_eq!(decode(&device), Err(MALFORMED), "device {subject}");
    }
    for subject in [0x00, 0x01, 0x04, 0xFF] {
        let mut aggregate = encode(&with_removed(0, 1));
        aggregate[3] = subject;

        assert_eq!(decode(&aggregate), Err(MALFORMED), "aggregate {subject}");
    }
}

#[test]
fn keys_out_of_order_or_repeated_are_refused() {
    let mut entries = ascending(2);
    entries.reverse();
    let repeated = vec![entries[0].clone(), entries[0].clone()];

    for out_of_order in [entries, repeated] {
        let notices = Notices {
            devices: out_of_order,
            ..Notices::default()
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
