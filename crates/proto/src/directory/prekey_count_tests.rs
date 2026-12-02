// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time prekeys of a publish-prekeys request are counted from the bytes
//! before protobuf runs: protobuf collects every entry of a repeated field
//! before the cap in `from_wire` applies, and an empty entry is two bytes on
//! the wire but a whole `OneTimePrekey` in memory, so a request of empty
//! entries is about 4 000 items before any refusal.
//!
//! The refusal is proved with an unreadable byte after the entries: protobuf
//! says `Malformed` about it, but only after it has read, and allocated for,
//! every entry before it. A count refusal shows the walk made it without
//! protobuf. The negative control shows protobuf alone does read the entries.

use prost::Message as _;

use super::check_one_time_prekey_count;
use crate::directory::{
    DirectoryEncodingError, PrekeyBatch,
    limits::{MAX_ONE_TIME_PREKEYS_PER_PUBLISH, MAX_PUBLISH_PREKEYS_REQUEST_BYTES},
    wire,
};

/// Tag of `PublishPrekeysRequest.account_id` (field 1, wire type 2).
const ACCOUNT_ID: u8 = 0x0a;
/// Tag of `device_id` (field 2, wire type 0).
const DEVICE_ID: u8 = 0x10;
/// Tag of `sequence` (field 3, wire type 0).
const SEQUENCE: u8 = 0x18;
/// Tag of `one_time_prekeys` (field 4, wire type 2).
const ONE_TIME_PREKEY: u8 = 0x22;
/// Tag of `signature` (field 5, wire type 2).
const SIGNATURE: u8 = 0x2a;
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

/// A request of `count` full one-time prekeys, as protobuf encodes it.
fn full_message(count: usize) -> wire::PublishPrekeysRequest {
    wire::PublishPrekeysRequest {
        account_id: vec![0xa0; 32],
        device_id: 3,
        sequence: 9,
        one_time_prekeys: (0..count)
            .map(|index| wire::OneTimePrekey {
                id: u32::try_from(index).expect("small") + 1,
                public_key: vec![0x05; 33],
            })
            .collect(),
        signature: vec![0x55; 64],
    }
}

#[test]
fn refusal_happens_before_protobuf() {
    let mut body = empty_entries(ONE_TIME_PREKEY, MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1);
    body.push(UNREADABLE);
    let expected = Err(DirectoryEncodingError::TooManyPrekeys {
        count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
        max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    });
    assert_eq!(check_one_time_prekey_count(&body), expected);
    // Through the decoder: `Malformed` would mean protobuf ran into the
    // unreadable byte, so this answer can only be the walk.
    assert_eq!(PrekeyBatch::decode(&body).map(|_| ()), expected);
}

/// Negative control of the test above: without the walk protobuf reads every
/// entry of the same bytes and keeps them, so only the walk keeps the
/// allocation from happening.
#[test]
fn protobuf_alone_collects_every_entry_of_the_same_bytes() {
    let body = empty_entries(ONE_TIME_PREKEY, MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1);
    let parsed = wire::PublishPrekeysRequest::decode(body.as_slice()).expect("decodes");
    assert_eq!(
        parsed.one_time_prekeys.len(),
        MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1
    );

    // The unreadable byte is what makes protobuf fail, after the entries.
    let mut unreadable = body;
    unreadable.push(UNREADABLE);
    assert!(wire::PublishPrekeysRequest::decode(unreadable.as_slice()).is_err());
}

#[test]
fn a_list_of_exactly_the_cap_passes_the_walk_and_one_more_is_refused() {
    assert_eq!(
        check_one_time_prekey_count(&empty_entries(
            ONE_TIME_PREKEY,
            MAX_ONE_TIME_PREKEYS_PER_PUBLISH
        )),
        Ok(())
    );
    assert_eq!(
        check_one_time_prekey_count(&empty_entries(
            ONE_TIME_PREKEY,
            MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1
        )),
        Err(DirectoryEncodingError::TooManyPrekeys {
            count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        })
    );
}

#[test]
fn a_length_that_does_not_end_or_runs_past_the_body_is_refused() {
    let tails = [Vec::new(), vec![0x80], vec![0x05, 1, 2, 3], vec![0xff; 11]];
    for tail in &tails {
        let mut body = vec![ONE_TIME_PREKEY];
        body.extend_from_slice(tail);
        assert_eq!(
            check_one_time_prekey_count(&body),
            Err(DirectoryEncodingError::Malformed),
            "{tail:?}"
        );
    }
}

#[test]
fn a_padded_length_is_refused_as_not_canonical() {
    // Length 1 spelled 0x81 0x00.
    let body = vec![ONE_TIME_PREKEY, 0x81, 0x00, 0x00];
    assert_eq!(
        check_one_time_prekey_count(&body),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

#[test]
fn a_top_level_tag_the_request_does_not_define_is_refused_as_not_canonical() {
    // Field 15, wire type 2: no field of the request.
    assert_eq!(
        check_one_time_prekey_count(&[0x7a, 0x00]),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

/// A tag byte with the continuation bit set is still one tag byte, as in
/// `identity_records/entry_count.rs`: 0xff is no top-level field of the
/// request, so the walk refuses it as `NotCanonical` rather than reading it
/// as an unterminated varint (`Malformed`).
#[test]
fn a_tag_byte_with_the_continuation_bit_set_is_not_canonical() {
    for body in [vec![0xff], vec![0xff; 2], vec![0xff; 11]] {
        assert_eq!(
            check_one_time_prekey_count(&body),
            Err(DirectoryEncodingError::NotCanonical),
            "{body:?}"
        );
    }
    // The decoder agrees, and refuses it at the same place: a full cap of
    // 0xff bytes would be `TooLarge` one byte earlier, so cap-sized input is
    // the walk's answer, not prost's.
    let full = vec![0xff; MAX_PUBLISH_PREKEYS_REQUEST_BYTES];
    assert_eq!(
        PrekeyBatch::decode(&full),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

/// The wiring of `one_body::skip_varint`; its case table is in
/// `one_body/tests.rs`.
#[test]
fn a_device_id_or_sequence_that_does_not_end_is_malformed_and_a_padded_one_passes() {
    for tag in [DEVICE_ID, SEQUENCE] {
        assert_eq!(
            check_one_time_prekey_count(&[tag, 0x80]),
            Err(DirectoryEncodingError::Malformed),
            "{tag:#04x}"
        );
        assert_eq!(
            check_one_time_prekey_count(&[tag, 0x83, 0x00]),
            Ok(()),
            "{tag:#04x}"
        );
    }
}

#[test]
fn the_singular_fields_are_skipped_without_counting() {
    let mut body = vec![ACCOUNT_ID, 32];
    body.extend_from_slice(&[0xa0; 32]);
    body.extend_from_slice(&[DEVICE_ID, 0x03]);
    body.extend_from_slice(&[SEQUENCE, 0x09]);
    body.extend(empty_entries(
        ONE_TIME_PREKEY,
        MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    ));
    body.extend_from_slice(&[SIGNATURE, 64]);
    body.extend_from_slice(&[0x55; 64]);
    assert_eq!(check_one_time_prekey_count(&body), Ok(()));
}

#[test]
fn a_full_batch_of_one_key_past_the_cap_is_refused_by_the_decoder() {
    let encoded = full_message(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1).encode_to_vec();
    assert!(encoded.len() <= MAX_PUBLISH_PREKEYS_REQUEST_BYTES);
    assert_eq!(
        PrekeyBatch::decode(&encoded),
        Err(DirectoryEncodingError::TooManyPrekeys {
            count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        })
    );
}
