// SPDX-License-Identifier: AGPL-3.0-only
//! The repeated entries of an identity record are counted from the bytes
//! before protobuf runs (PS-838): protobuf collects every entry of a repeated
//! field before the caps in `fields` and `device_fields` apply, and an empty
//! entry is two bytes on the wire but a whole item in memory, so a record of
//! 64 KiB of them is about 32 000 items before any refusal.
//!
//! The refusals are proved with an unreadable byte after the entries: protobuf
//! says `Malformed` about it, but only after it has read, and allocated for,
//! every entry before it. A count refusal shows the walk made it without
//! protobuf. The negative control shows protobuf alone does read the entries.

use prost::Message as _;

use super::{CountedList, check_entry_counts};
use crate::identity_records::{
    DeviceList, IdentityDoc, MAX_DEVICE_ENTRIES, MAX_NETWORKS, RecordEncodingError, RecordField,
    Signed, wire,
};

/// Tag of `IdentityDoc.network_ids` (field 5, wire type 2).
const NETWORK_ID: u8 = 0x2a;
/// Tag of `DeviceList.devices` (field 3, wire type 2).
const DEVICE_ENTRY: u8 = 0x1a;
/// A byte that is no protobuf at all (field number zero).
const UNREADABLE: u8 = 0x00;

/// `count` empty entries under `tag`, each two bytes: the shape that makes
/// protobuf allocate the most item space per byte of input.
fn empty_entries(tag: u8, count: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(count * 2);
    for _ in 0..count {
        bytes.extend([tag, 0]);
    }
    bytes
}

/// Every counted list with its tag, its cap and the field its refusal names.
fn counted_lists() -> [(CountedList, u8, usize, RecordField); 2] {
    [
        (
            CountedList::NetworkIds,
            NETWORK_ID,
            MAX_NETWORKS,
            RecordField::NetworkIds,
        ),
        (
            CountedList::Devices,
            DEVICE_ENTRY,
            MAX_DEVICE_ENTRIES,
            RecordField::Devices,
        ),
    ]
}

#[test]
fn refusal_happens_before_protobuf() {
    for (list, tag, cap, field) in counted_lists() {
        let mut body = empty_entries(tag, cap + 1);
        body.push(UNREADABLE);
        let expected = Err(RecordEncodingError::TooManyEntries {
            field,
            count: cap + 1,
            max: cap,
        });
        assert_eq!(check_entry_counts(list, &body), expected, "{field}");
        // Through the decoder: `Malformed` would mean protobuf ran into the
        // unreadable byte, so this answer can only be the walk.
        let decoded = match list {
            CountedList::NetworkIds => Signed::<IdentityDoc>::decode(&body).map(|_| ()),
            CountedList::Devices => Signed::<DeviceList>::decode(&body).map(|_| ()),
        };
        assert_eq!(decoded, expected, "{field}");
    }
}

/// Negative control of the test above: without the walk protobuf reads every
/// entry of the same bytes and keeps them, so only the walk keeps the
/// allocation from happening.
#[test]
fn protobuf_alone_collects_every_entry_of_the_same_bytes() {
    let networks = empty_entries(NETWORK_ID, MAX_NETWORKS + 1);
    let parsed = wire::IdentityDoc::decode(networks.as_slice()).expect("decodes");
    assert_eq!(parsed.network_ids.len(), MAX_NETWORKS + 1);

    let devices = empty_entries(DEVICE_ENTRY, MAX_DEVICE_ENTRIES + 1);
    let parsed = wire::DeviceList::decode(devices.as_slice()).expect("decodes");
    assert_eq!(parsed.devices.len(), MAX_DEVICE_ENTRIES + 1);

    // The unreadable byte is what makes protobuf fail, after the entries.
    let mut unreadable = networks;
    unreadable.push(UNREADABLE);
    assert!(wire::IdentityDoc::decode(unreadable.as_slice()).is_err());
}

#[test]
fn a_list_of_exactly_the_cap_passes_the_walk_and_one_more_is_refused() {
    for (list, tag, cap, field) in counted_lists() {
        assert_eq!(
            check_entry_counts(list, &empty_entries(tag, cap)),
            Ok(()),
            "{field}"
        );
        assert_eq!(
            check_entry_counts(list, &empty_entries(tag, cap + 1)),
            Err(RecordEncodingError::TooManyEntries {
                field,
                count: cap + 1,
                max: cap,
            }),
            "{field}"
        );
    }
}

#[test]
fn a_record_with_one_entry_past_the_cap_is_refused_by_the_decoder() {
    let networks = empty_entries(NETWORK_ID, MAX_NETWORKS + 1);
    assert_eq!(
        Signed::<IdentityDoc>::decode(&networks),
        Err(RecordEncodingError::TooManyEntries {
            field: RecordField::NetworkIds,
            count: MAX_NETWORKS + 1,
            max: MAX_NETWORKS,
        })
    );

    let devices = empty_entries(DEVICE_ENTRY, MAX_DEVICE_ENTRIES + 1);
    assert_eq!(
        Signed::<DeviceList>::decode(&devices),
        Err(RecordEncodingError::TooManyEntries {
            field: RecordField::Devices,
            count: MAX_DEVICE_ENTRIES + 1,
            max: MAX_DEVICE_ENTRIES,
        })
    );
}

#[test]
fn a_length_that_does_not_end_or_runs_past_the_body_is_refused() {
    let tails = [Vec::new(), vec![0x80], vec![0x05, 1, 2, 3], vec![0xff; 11]];
    for (list, tag, _, field) in counted_lists() {
        for tail in &tails {
            let mut body = vec![tag];
            body.extend_from_slice(tail);
            assert_eq!(
                check_entry_counts(list, &body),
                Err(RecordEncodingError::Malformed),
                "{field}: {tail:?}"
            );
        }
    }
}

#[test]
fn a_padded_length_is_refused_as_not_canonical() {
    // Length 1 spelled 0x81 0x00.
    for (list, tag, _, field) in counted_lists() {
        let body = vec![tag, 0x81, 0x00, 1];
        assert_eq!(
            check_entry_counts(list, &body),
            Err(RecordEncodingError::NotCanonical),
            "{field}"
        );
    }
}

#[test]
fn a_top_level_tag_the_record_does_not_define_is_refused_as_not_canonical() {
    // Field 10, wire type 2: no field of either record.
    for list in [CountedList::NetworkIds, CountedList::Devices] {
        assert_eq!(
            check_entry_counts(list, &[0x52, 0x00]),
            Err(RecordEncodingError::NotCanonical)
        );
    }
}

#[test]
fn the_version_varint_is_skipped_without_counting() {
    for (list, tag, cap, field) in counted_lists() {
        let mut body = vec![0x10, 0x07];
        body.extend(empty_entries(tag, cap));
        assert_eq!(check_entry_counts(list, &body), Ok(()), "{field}");
    }
}
