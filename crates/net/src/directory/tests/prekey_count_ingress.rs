// SPDX-License-Identifier: AGPL-3.0-only
//! The node's ingress counts the `one_time_prekeys` of a `publish_prekeys`
//! request before protobuf runs (PS-844 F1): `DirectoryRequest::decode` walks
//! the body, so prost never collects more entries than the cap. A refusal as
//! the count error, with an unreadable byte after the entries, shows the walk
//! made it before protobuf; the negative control shows protobuf alone keeps
//! every entry of the same bytes.

use pigeon_proto::directory::DirectoryEncodingError;
use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use super::*;

/// Tag of `DirectoryRequest.publish_prekeys` (field 4, wire type 2).
const PUBLISH_PREKEYS_TAG: u8 = 0x22;
/// Tag of `PublishPrekeysRequest.one_time_prekeys` (field 4, wire type 2).
const ONE_TIME_PREKEY_TAG: u8 = 0x22;
/// A byte that is no protobuf at all (field number zero).
const UNREADABLE: u8 = 0x00;

/// The minimal length varint of `value`, so the envelope is canonical.
fn length_varint(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let seven_bits = u8::try_from(value & 0x7f).expect("seven bits");
        value >>= 7;
        if value == 0 {
            bytes.push(seven_bits);
            return bytes;
        }
        bytes.push(seven_bits | 0x80);
    }
}

/// A `DirectoryRequest` envelope whose `publish_prekeys` body is `entries`
/// empty `OneTimePrekey` messages (two bytes each) followed by `tail`; the
/// outer length covers the whole body, so the envelope passes the one-body
/// check and only the body's contents differ.
fn envelope(entries: usize, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(entries * 2 + tail.len());
    for _ in 0..entries {
        body.extend([ONE_TIME_PREKEY_TAG, 0x00]);
    }
    body.extend_from_slice(tail);
    let mut bytes = vec![PUBLISH_PREKEYS_TAG];
    bytes.extend(length_varint(body.len()));
    bytes.extend(body);
    bytes
}

/// The refusal the walk gives one entry past the cap.
fn count_error() -> DirectoryWireError {
    DirectoryWireError::Content(DirectoryEncodingError::TooManyPrekeys {
        count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
        max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    })
}

#[test]
fn a_publish_prekeys_envelope_past_the_cap_is_refused_by_the_count_not_by_protobuf() {
    // `Malformed` would mean protobuf ran into the unreadable byte, so this
    // answer can only be the walk.
    let bytes = envelope(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1, &[UNREADABLE]);
    assert_eq!(DirectoryRequest::decode(&bytes), Err(count_error()));
}

/// Negative control of the test above: straight into protobuf, the same
/// envelope without the unreadable tail keeps every entry past the cap, so
/// only the walk keeps the allocation from happening.
#[test]
fn protobuf_alone_keeps_every_empty_entry_past_the_cap() {
    let bytes = envelope(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1, &[]);
    let parsed = wire::DirectoryRequest::decode(bytes.as_slice()).expect("decodes");
    let Some(wire::directory_request::Body::PublishPrekeys(batch)) = parsed.body else {
        panic!("protobuf did not keep the publish_prekeys body");
    };
    assert_eq!(
        batch.one_time_prekeys.len(),
        MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1
    );

    // The unreadable byte is what makes protobuf fail, after the entries.
    let tailed = envelope(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1, &[UNREADABLE]);
    assert!(wire::DirectoryRequest::decode(tailed.as_slice()).is_err());
}

#[test]
fn exactly_the_cap_of_empty_entries_is_not_refused_by_the_count() {
    // The walk passes at the cap; the batch then fails a later field check
    // (no device id), which is not this test's concern.
    let bytes = envelope(MAX_ONE_TIME_PREKEYS_PER_PUBLISH, &[]);
    let error = DirectoryRequest::decode(&bytes).expect_err("the batch is not valid");
    assert!(
        !matches!(
            error,
            DirectoryWireError::Content(DirectoryEncodingError::TooManyPrekeys { .. })
        ),
        "{error:?}"
    );
}

#[test]
fn an_over_count_publish_prekeys_request_is_kept_unreadable_for_an_answer() {
    let bytes = envelope(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1, &[UNREADABLE]);
    assert_eq!(
        DirectoryRequest::decode_or_unreadable(&bytes),
        Ok(DirectoryRequest::Unreadable(count_error()))
    );
}
