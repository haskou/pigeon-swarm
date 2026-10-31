// SPDX-License-Identifier: AGPL-3.0-only
//! The body is the one field of a request envelope, checked before protobuf
//! runs (SL-PS827 round 2): a protobuf `oneof` keeps the last body it reads, so
//! a short body under a large cap followed by a second body would make
//! protobuf allocate for the second one first. A first byte that is no body
//! tag is refused by the cap lookup before protobuf reads anything.

use super::*;
use crate::directory::request::check_one_body_field;

const PUBLISH_RECORD_TAG: u8 = 0x0a;
const FETCH_RECORD_TAG: u8 = 0x12;

/// A `PublishPrekeys` request whose batch holds `entries` empty
/// `OneTimePrekey` messages, two bytes each on the wire.
fn empty_entries_request(entries: usize) -> Vec<u8> {
    request_bytes(wire::directory_request::Body::PublishPrekeys(
        wire::PublishPrekeysRequest {
            one_time_prekeys: vec![wire::OneTimePrekey::default(); entries],
            ..Default::default()
        },
    ))
}

/// The most empty entries a trailing batch can hold after `leading` bytes
/// while the whole message stays within the cap of the first byte, less the
/// envelope framing of the batch (tag and a three-byte length) and one spare
/// byte for [`with_unreadable_tail`].
fn entries_that_fit_after(leading: &[u8]) -> usize {
    let cap = caps::request_cap(leading[0]).unwrap();
    (cap - leading.len() - 5) / 2
}

/// `bytes` with one byte that is no protobuf at all (field number zero) at the
/// end. Protobuf says `Malformed` about it only after it has read, and
/// allocated for, everything before it; so a refusal as `NotCanonical` shows
/// the check before protobuf made it. Without the tail, protobuf and the
/// re-encode check also end in `NotCanonical` and hide which check fired.
pub(super) fn with_unreadable_tail(bytes: &[u8]) -> Vec<u8> {
    let mut tailed = bytes.to_vec();
    tailed.push(0x00);
    tailed
}

/// A short `PublishRecord` body, then a batch of empty entries that fills the
/// rest of the cap of a record: protobuf would keep the batch.
fn record_then_empty_entries() -> (Vec<u8>, usize) {
    let mut bytes = DirectoryRequest::PublishRecord {
        kind: RecordKind::Profile,
        record: vec![1, 2, 3],
    }
    .encode()
    .unwrap();
    let entries = entries_that_fit_after(&bytes);
    bytes.extend(empty_entries_request(entries));
    assert!(bytes.len() <= caps::request_cap(PUBLISH_RECORD_TAG).unwrap());
    (bytes, entries)
}

/// Bytes whose first byte is no request tag, then a batch of many empty
/// entries: protobuf would skip the leading unknown field and keep the batch.
fn foreign_first_byte_then_empty_entries(leading: &[u8]) -> (Vec<u8>, usize) {
    let entries = (MAX_DIRECTORY_MESSAGE_BYTES - leading.len() - 5) / 2;
    let mut bytes = leading.to_vec();
    bytes.extend(empty_entries_request(entries));
    assert!(bytes.len() <= MAX_DIRECTORY_MESSAGE_BYTES);
    (bytes, entries)
}

/// Leading fields protobuf skips as unknown when it reads a request.
const FOREIGN_LEADING_FIELDS: [&[u8]; 4] = [
    // A varint field 8 (a tag no message of the protocol has).
    &[0x40, 0x00],
    // The error response tag of the response oneof, empty.
    &[0x32, 0x00],
    // A varint field 9.
    &[0x48, 0x01],
    // A length-delimited field 11, empty.
    &[0x5a, 0x00],
];

/// Leading bytes that protobuf itself refuses for a request: field 1 as a
/// varint (the body is length-delimited) and field number zero.
const REFUSED_LEADING_FIELDS: [&[u8]; 2] = [&[0x08, 0x01], &[0x00, 0x00]];

#[test]
fn a_short_body_followed_by_a_body_of_any_kind_is_refused_before_protobuf_reads_it() {
    let mut pairs_by_first_tag = std::collections::BTreeMap::<u8, usize>::new();
    for first in every_request() {
        for second in every_request() {
            let mut bytes = first.encode().unwrap();
            bytes.extend(second.encode().unwrap());
            if bytes.len() + 1 > caps::request_cap(bytes[0]).unwrap() {
                continue;
            }
            for input in [bytes.clone(), with_unreadable_tail(&bytes)] {
                assert_eq!(
                    DirectoryRequest::decode(&input),
                    Err(DirectoryWireError::NotCanonical),
                    "{first:?} then {second:?}"
                );
            }
            *pairs_by_first_tag.entry(bytes[0]).or_default() += 1;
        }
    }
    // Every kind of first body is tried with at least one second body.
    assert_eq!(pairs_by_first_tag.len(), every_request().len());
    assert!(pairs_by_first_tag.values().all(|&pairs| pairs >= 1));
}

#[test]
fn a_short_body_followed_by_many_empty_entries_within_the_stream_cap_is_refused() {
    let (bytes, entries) = record_then_empty_entries();
    assert!(entries > 30_000, "{entries} empty entries");
    for input in [bytes.clone(), with_unreadable_tail(&bytes)] {
        assert_eq!(
            DirectoryRequest::decode(&input),
            Err(DirectoryWireError::NotCanonical)
        );
    }
    assert_eq!(
        DirectoryRequest::decode_or_unreadable(&bytes),
        Ok(DirectoryRequest::Unreadable(
            DirectoryWireError::NotCanonical
        ))
    );
}

#[test]
fn a_first_byte_that_is_no_body_tag_with_many_empty_entries_is_refused_before_decoding() {
    for leading in FOREIGN_LEADING_FIELDS
        .into_iter()
        .chain(REFUSED_LEADING_FIELDS)
    {
        let (bytes, entries) = foreign_first_byte_then_empty_entries(leading);
        assert!(entries > 30_000, "{entries} empty entries");
        for input in [bytes.clone(), with_unreadable_tail(&bytes)] {
            assert_eq!(
                DirectoryRequest::decode(&input),
                Err(DirectoryWireError::UnknownBody),
                "leading {leading:02x?}"
            );
        }
    }
}

/// Negative control of the two tests above: protobuf alone keeps the trailing
/// batch with every empty entry allocated, so only the checks before it
/// refuse these bytes.
#[test]
fn protobuf_alone_keeps_the_trailing_batch_with_all_its_empty_entries() {
    let (record_first, entries) = record_then_empty_entries();
    let mut cases = vec![(record_first, entries)];
    cases.extend(
        FOREIGN_LEADING_FIELDS
            .into_iter()
            .map(foreign_first_byte_then_empty_entries),
    );
    for (bytes, entries) in cases {
        let parsed = wire::DirectoryRequest::decode(bytes.as_slice()).unwrap();
        let Some(wire::directory_request::Body::PublishPrekeys(batch)) = parsed.body else {
            panic!(
                "protobuf did not keep the last body of {:02x?}",
                &bytes[..2]
            );
        };
        assert_eq!(batch.one_time_prekeys.len(), entries);
    }
}

#[test]
fn every_request_whose_body_is_its_one_field_is_accepted() {
    for request in every_request() {
        let bytes = request.encode().unwrap();
        assert_eq!(check_one_body_field(&bytes), Ok(()), "{request:?}");
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(request));
    }
}

#[test]
fn a_record_whose_length_varint_takes_one_two_or_three_bytes_is_accepted() {
    for length in [0_usize, 127, 128, 16_383, 16_384, MAX_RECORD_FIELD_BYTES] {
        let request = DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: vec![9; length],
        };
        let bytes = request.encode().unwrap();
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(request), "{length}");
    }
}

#[test]
fn one_byte_after_the_body_is_not_canonical_and_one_byte_short_is_malformed() {
    for request in every_request() {
        let bytes = request.encode().unwrap();
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            DirectoryRequest::decode(&longer),
            Err(DirectoryWireError::NotCanonical),
            "{request:?}"
        );
        assert_eq!(
            DirectoryRequest::decode(&bytes[..bytes.len() - 1]),
            Err(DirectoryWireError::Malformed),
            "{request:?}"
        );
    }
}

#[test]
fn an_overlong_length_varint_is_not_canonical() {
    let bytes = fetch_bundle_bytes(3, &ACCOUNT);
    assert!(bytes[1] < 0x80);
    // The same length, spelled with a continuation byte and a zero.
    let mut overlong = vec![bytes[0], bytes[1] | 0x80, 0x00];
    overlong.extend_from_slice(&bytes[2..]);
    assert_eq!(
        DirectoryRequest::decode(&overlong),
        Err(DirectoryWireError::NotCanonical)
    );
    // An empty body spelled in two bytes spans the message exactly, so only
    // the minimal-length rule refuses it.
    assert_eq!(
        DirectoryRequest::decode(&[FETCH_RECORD_TAG, 0x80, 0x00]),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn an_overlong_length_varint_is_refused_before_protobuf_reads_the_body() {
    // The body `0a 7f` is a field that runs past its own end, so protobuf
    // alone says `Malformed` about it. With a padded length the first
    // refusal must be `NotCanonical`, which only a check before protobuf
    // gives: the re-encode check comes after protobuf has parsed the body.
    let unpadded = [FETCH_RECORD_TAG, 0x02, 0x0a, 0x7f];
    assert_eq!(
        DirectoryRequest::decode(&unpadded),
        Err(DirectoryWireError::Malformed)
    );
    let padded = [FETCH_RECORD_TAG, 0x82, 0x00, 0x0a, 0x7f];
    assert_eq!(
        DirectoryRequest::decode(&padded),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn a_body_that_runs_past_the_end_is_malformed() {
    let mut longer_than_the_bytes = fetch_bundle_bytes(3, &ACCOUNT);
    longer_than_the_bytes[1] += 1;
    assert_eq!(
        DirectoryRequest::decode(&longer_than_the_bytes),
        Err(DirectoryWireError::Malformed)
    );
}

#[test]
fn a_length_varint_that_does_not_end_or_does_not_fit_64_bits_is_malformed() {
    let tag = FETCH_RECORD_TAG;
    let mut eleven_bytes = vec![tag];
    eleven_bytes.extend_from_slice(&[0x80; 10]);
    eleven_bytes.push(0x01);
    let mut tenth_byte_too_wide = vec![tag];
    tenth_byte_too_wide.extend_from_slice(&[0x80; 9]);
    tenth_byte_too_wide.push(0x02);
    let mut length_of_u64_max = vec![tag];
    length_of_u64_max.extend_from_slice(&[0xff; 9]);
    length_of_u64_max.push(0x01);
    let cases: [(&str, Vec<u8>); 5] = [
        ("no length byte", vec![tag]),
        ("length byte that continues, then nothing", vec![tag, 0xff]),
        ("eleven bytes", eleven_bytes),
        ("tenth byte over bit 63", tenth_byte_too_wide),
        ("length of u64::MAX", length_of_u64_max),
    ];
    for (name, bytes) in cases {
        assert_eq!(
            DirectoryRequest::decode(&bytes),
            Err(DirectoryWireError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn a_tenth_length_byte_over_bit_63_is_malformed_in_the_check_itself() {
    let mut too_wide = vec![FETCH_RECORD_TAG];
    too_wide.extend_from_slice(&[0x80; 9]);
    too_wide.push(0x02);
    assert_eq!(
        check_one_body_field(&too_wide),
        Err(DirectoryWireError::Malformed)
    );
}

#[test]
fn an_empty_body_spanning_the_whole_message_passes_the_check() {
    assert_eq!(check_one_body_field(&[FETCH_RECORD_TAG, 0x00]), Ok(()));
}
