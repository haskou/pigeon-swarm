// SPDX-License-Identifier: AGPL-3.0-only
//! The body is the one field of a response envelope, checked before protobuf
//! runs (PS-834), as for a request (`one_body`): a protobuf `oneof` keeps the
//! last body it reads, so a response that starts as one kind could carry a
//! second body of another kind that protobuf keeps and that the first byte
//! never named. The first byte decides the cap, so the second body gets the
//! room of the first kind.

use super::one_body::with_unreadable_tail;
use super::*;

/// The tag of every response body field (`DirectoryResponse` fields 1 to 6).
const RESPONSE_TAGS: [u8; 6] = [0x0a, 0x12, 0x1a, 0x22, 0x2a, 0x32];

fn response_tag(response: &DirectoryResponse) -> u8 {
    response.encode().unwrap()[0]
}

#[test]
fn a_response_body_followed_by_a_body_of_any_kind_is_refused_before_protobuf_reads_it() {
    let mut pairs_by_first_tag = std::collections::BTreeMap::<u8, usize>::new();
    for first in every_response() {
        for second in every_response() {
            let mut bytes = first.encode().unwrap();
            bytes.extend(second.encode().unwrap());
            if bytes.len() + 1 > caps::response_cap(bytes[0]).unwrap() {
                continue;
            }
            // Without the tail, protobuf and the re-encode check also end in
            // `NotCanonical`; with it, protobuf says `Malformed`, so only the
            // check before protobuf gives `NotCanonical`.
            for input in [bytes.clone(), with_unreadable_tail(&bytes)] {
                assert_eq!(
                    DirectoryResponse::decode(&input),
                    Err(DirectoryWireError::NotCanonical),
                    "{first:?} then {second:?}"
                );
            }
            *pairs_by_first_tag.entry(bytes[0]).or_default() += 1;
        }
    }
    // Every kind of first body is tried with at least one second body.
    let tags: Vec<u8> = pairs_by_first_tag.keys().copied().collect();
    assert_eq!(tags, RESPONSE_TAGS);
    assert!(pairs_by_first_tag.values().all(|&pairs| pairs >= 1));
}

/// Negative control of the test above: protobuf alone keeps the trailing body
/// of a different kind (the first one is lost), so only the check before it
/// refuses these bytes.
#[test]
fn protobuf_alone_keeps_the_trailing_response_body() {
    let mut kept = 0;
    for first in every_response() {
        for second in every_response() {
            if response_tag(&first) == response_tag(&second) {
                continue;
            }
            let mut bytes = first.encode().unwrap();
            let second_bytes = second.encode().unwrap();
            bytes.extend(&second_bytes);
            let parsed = wire::DirectoryResponse::decode(bytes.as_slice()).unwrap();
            let expected = wire::DirectoryResponse::decode(second_bytes.as_slice()).unwrap();
            assert_eq!(parsed.body, expected.body, "{first:?} then {second:?}");
            kept += 1;
        }
    }
    assert!(kept > 20, "{kept} pairs");
}

#[test]
fn a_response_with_a_second_body_in_the_room_of_a_fetched_record_is_refused() {
    // The first byte names a fetched record (cap 65 536, its record at most 65 520). A trailing error
    // response is a body of a kind that may be at most 128 bytes; here it
    // sits in the room of the first.
    let mut bytes = DirectoryResponse::FetchRecord { record: Vec::new() }
        .encode()
        .unwrap();
    bytes.extend(DirectoryResponse::stale(3).encode().unwrap());
    assert_eq!(
        wire::DirectoryResponse::decode(bytes.as_slice())
            .unwrap()
            .body,
        Some(wire::directory_response::Body::Error(wire::ErrorResponse {
            code: ErrorCode::Stale.into(),
            current: 3,
        }))
    );
    assert_eq!(
        DirectoryResponse::decode(&with_unreadable_tail(&bytes)),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn a_fetched_record_whose_length_varint_takes_one_two_or_three_bytes_is_accepted() {
    for length in [0_usize, 127, 128, 16_383, 16_384, MAX_RECORD_BYTES] {
        let response = DirectoryResponse::FetchRecord {
            record: vec![9; length],
        };
        let bytes = response.encode().unwrap();
        assert_eq!(DirectoryResponse::decode(&bytes), Ok(response), "{length}");
    }
}

#[test]
fn one_byte_after_a_response_is_not_canonical_and_one_byte_short_is_malformed() {
    for response in every_response() {
        let bytes = response.encode().unwrap();
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            DirectoryResponse::decode(&longer),
            Err(DirectoryWireError::NotCanonical),
            "{response:?}"
        );
        assert_eq!(
            DirectoryResponse::decode(&bytes[..bytes.len() - 1]),
            Err(DirectoryWireError::Malformed),
            "{response:?}"
        );
    }
}

#[test]
fn a_padded_length_varint_is_refused_before_protobuf_reads_the_response_body() {
    for tag in RESPONSE_TAGS {
        // The body `0a 7f` is a field that runs past its own end, so protobuf
        // alone says `Malformed` about it. With a padded length the first
        // refusal must be `NotCanonical`, which only a check before protobuf
        // gives.
        assert_eq!(
            DirectoryResponse::decode(&[tag, 0x02, 0x0a, 0x7f]),
            Err(DirectoryWireError::Malformed),
            "tag {tag:#04x}"
        );
        assert_eq!(
            DirectoryResponse::decode(&[tag, 0x82, 0x00, 0x0a, 0x7f]),
            Err(DirectoryWireError::NotCanonical),
            "tag {tag:#04x}"
        );
        // An empty body spelled in two bytes spans the message exactly, so
        // only the minimal-length rule refuses it.
        assert_eq!(
            DirectoryResponse::decode(&[tag, 0x80, 0x00]),
            Err(DirectoryWireError::NotCanonical),
            "tag {tag:#04x}"
        );
    }
}

#[test]
fn a_response_body_that_runs_past_the_end_is_malformed() {
    for tag in RESPONSE_TAGS {
        // Declares two body bytes, holds one. The tail trick is not usable
        // here: protobuf also says `Malformed`, so this pins the mapping only.
        assert_eq!(
            DirectoryResponse::decode(&[tag, 0x02, 0x08]),
            Err(DirectoryWireError::Malformed),
            "tag {tag:#04x}"
        );
        let mut longer_than_the_bytes = DirectoryResponse::PublishRecord { version: 4 }
            .encode()
            .unwrap();
        longer_than_the_bytes[0] = tag;
        longer_than_the_bytes[1] += 1;
        assert_eq!(
            DirectoryResponse::decode(&longer_than_the_bytes),
            Err(DirectoryWireError::Malformed),
            "tag {tag:#04x}"
        );
    }
}

#[test]
fn a_response_length_varint_that_does_not_end_or_does_not_fit_64_bits_is_malformed() {
    for tag in RESPONSE_TAGS {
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
                DirectoryResponse::decode(&bytes),
                Err(DirectoryWireError::Malformed),
                "tag {tag:#04x}, {name}"
            );
        }
    }
}
