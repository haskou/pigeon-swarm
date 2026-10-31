// SPDX-License-Identifier: AGPL-3.0-only
//! The entries of a `Get` or `ReadIntro` response are counted from the bytes
//! before protobuf runs (PS-835): protobuf collects every entry of a repeated
//! field before any cap applies, and an empty entry is two bytes on the wire
//! but a whole `Vec` in memory, so 1 MiB of them is more than 500 000 items.
//!
//! The refusals are proved with an unreadable byte inside the body, after the
//! entries: protobuf says `Malformed` about it, but only after it has read,
//! and allocated for, everything before it. A refusal as anything else shows
//! the walk made it without protobuf. The negative controls show protobuf
//! alone does read the entries.

use super::*;
use crate::mailbox_v1::limits::{
    INTRO_BLOB_NAME_BYTES, MAX_GET_BLOBS, MAX_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
};

/// Envelope tag of the `Get` response (field 2, wire type 2).
const GET_TAG: u8 = 0x12;
/// Envelope tag of the `ReadIntro` response (field 8, wire type 2).
const READ_INTRO_TAG: u8 = 0x42;
/// Entry tag of `blobs` (field 1).
const BLOB: u8 = 0x0a;
/// Entry tag of `names` (field 2).
const NAME: u8 = 0x12;
/// A byte that is no protobuf at all (field number zero).
const UNREADABLE: u8 = 0x00;

/// `count` entries of `content` under `tag`. Contents stay under 128 bytes, so
/// each length is one byte.
fn entries(tag: u8, content: &[u8], count: usize) -> Vec<u8> {
    let length = u8::try_from(content.len()).unwrap();
    assert!(length < 0x80);
    let mut bytes = Vec::with_capacity(count * (content.len() + 2));
    for _ in 0..count {
        bytes.extend([tag, length]);
        bytes.extend_from_slice(content);
    }
    bytes
}

/// The envelope with `body` as its one field.
fn envelope(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    prost::encoding::encode_varint(body.len() as u64, &mut bytes);
    bytes.extend_from_slice(body);
    bytes
}

/// A body of `count` empty entries under `tag` that fills the overall cap.
fn empty_entries_filling_the_cap(tag: u8) -> (Vec<u8>, usize) {
    let count = (MAX_RESPONSE_BYTES - 16) / 2;
    (entries(tag, &[], count), count)
}

fn name() -> Vec<u8> {
    vec![2; INTRO_BLOB_NAME_BYTES]
}

#[test]
fn a_get_response_of_empty_blobs_that_fills_the_cap_is_refused_at_the_first_blob_past_the_limit() {
    let (mut body, count) = empty_entries_filling_the_cap(BLOB);
    assert!(count > 500_000, "{count} empty blobs");
    body.push(UNREADABLE);
    let bytes = envelope(GET_TAG, &body);
    assert!(bytes.len() <= MAX_RESPONSE_BYTES);
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn an_intro_read_response_of_empty_names_that_fills_the_cap_is_refused_at_the_first_name_past_the_limit()
 {
    let (mut body, count) = empty_entries_filling_the_cap(NAME);
    assert!(count > 500_000, "{count} empty names");
    body.push(UNREADABLE);
    let bytes = envelope(READ_INTRO_TAG, &body);
    assert!(bytes.len() <= MAX_RESPONSE_BYTES);
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooManyNames(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn an_intro_read_response_of_empty_blobs_is_refused_at_the_first_blob_past_the_limit() {
    let (mut body, _) = empty_entries_filling_the_cap(BLOB);
    body.push(UNREADABLE);
    assert_eq!(
        decode_response_error(&envelope(READ_INTRO_TAG, &body)),
        MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
    );
}

/// Negative control of the three tests above: without the walk protobuf reads
/// every entry. It allocates the items and keeps them, so only the walk keeps
/// the allocation from happening.
#[test]
fn protobuf_alone_collects_every_empty_entry_of_the_same_bytes() {
    let (blobs, blob_count) = empty_entries_filling_the_cap(BLOB);
    let parsed = wire::MailboxResponse::decode(envelope(GET_TAG, &blobs).as_slice()).unwrap();
    let Some(wire::mailbox_response::Body::Get(get)) = parsed.body else {
        panic!("not a get response");
    };
    assert_eq!(get.blobs.len(), blob_count);

    let (names, name_count) = empty_entries_filling_the_cap(NAME);
    let parsed =
        wire::MailboxResponse::decode(envelope(READ_INTRO_TAG, &names).as_slice()).unwrap();
    let Some(wire::mailbox_response::Body::ReadIntro(read)) = parsed.body else {
        panic!("not an intro read response");
    };
    assert_eq!(read.names.len(), name_count);

    // The unreadable byte is what makes protobuf fail, after the entries.
    let mut unreadable = blobs;
    unreadable.push(UNREADABLE);
    assert!(wire::MailboxResponse::decode(envelope(GET_TAG, &unreadable).as_slice()).is_err());
}

#[test]
fn a_get_response_of_exactly_the_blob_limit_is_accepted_and_one_more_is_refused() {
    let at_limit = envelope(GET_TAG, &entries(BLOB, &[1], MAX_GET_BLOBS));
    assert_eq!(
        Response::decode(&at_limit),
        Ok(Response::Get {
            blobs: vec![vec![1]; MAX_GET_BLOBS]
        })
    );
    let past_limit = envelope(GET_TAG, &entries(BLOB, &[1], MAX_GET_BLOBS + 1));
    assert_eq!(
        decode_response_error(&past_limit),
        MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn an_intro_read_response_of_exactly_the_blob_and_name_limit_is_accepted() {
    let mut body = entries(BLOB, &[1], MAX_GET_BLOBS);
    body.extend(entries(NAME, &name(), MAX_GET_BLOBS));
    let decoded = Response::decode(&envelope(READ_INTRO_TAG, &body)).unwrap();
    let Response::ReadIntro { blobs, names } = decoded else {
        panic!("not an intro read response");
    };
    assert_eq!((blobs.len(), names.len()), (MAX_GET_BLOBS, MAX_GET_BLOBS));
}

#[test]
fn an_intro_read_response_with_one_blob_past_the_limit_is_refused() {
    let mut body = entries(BLOB, &[1], MAX_GET_BLOBS + 1);
    body.extend(entries(NAME, &name(), MAX_GET_BLOBS));
    assert_eq!(
        decode_response_error(&envelope(READ_INTRO_TAG, &body)),
        MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn an_intro_read_response_with_one_name_past_the_limit_is_refused_as_too_many_names() {
    // Without the walk the answer would be `NameCountMismatch` (65 names for
    // 64 blobs), only after protobuf collected the names.
    let mut body = entries(BLOB, &[1], MAX_GET_BLOBS);
    body.extend(entries(NAME, &name(), MAX_GET_BLOBS + 1));
    assert_eq!(
        decode_response_error(&envelope(READ_INTRO_TAG, &body)),
        MailboxV1Error::TooManyNames(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn an_entry_past_the_limit_is_refused_whatever_follows_it() {
    // The count is checked when the tag of entry 65 is read: the entry itself
    // is cut short and padded, and still the answer is the count.
    for after_tag in [vec![], vec![0x80, 0x00], vec![0x05, 1]] {
        let mut body = entries(BLOB, &[1], MAX_GET_BLOBS);
        body.push(BLOB);
        body.extend(after_tag);
        assert_eq!(
            decode_response_error(&envelope(GET_TAG, &body)),
            MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
        );
    }
}

#[test]
fn a_field_that_is_not_an_entry_of_the_response_is_refused_before_protobuf_reads_it() {
    let get_only_refusals: [(&str, Vec<u8>); 3] = [
        ("a name in a get response", entries(NAME, &name(), 1)),
        (
            "more names than the limit in a get response",
            entries(NAME, &name(), MAX_GET_BLOBS + 1),
        ),
        ("a name after a blob", {
            let mut body = entries(BLOB, &[1], 1);
            body.extend(entries(NAME, &name(), 1));
            body
        }),
    ];
    let refusals: [(&str, Vec<u8>); 6] = [
        ("an unknown field 3", entries(0x1a, &[1], 1)),
        ("field 15", entries(0x7a, &[1], 1)),
        ("a varint where field 1 is bytes", vec![0x08, 0x01]),
        ("a fixed 32-bit field 1", vec![0x0d, 1, 2, 3, 4]),
        ("a tag of two bytes", vec![0x8a, 0x00, 0x00]),
        ("the end-of-group tag of field 1", vec![0x0c]),
    ];
    for (what, mut body) in get_only_refusals.into_iter().chain(refusals.clone()) {
        body.push(UNREADABLE);
        assert_eq!(
            decode_response_error(&envelope(GET_TAG, &body)),
            MailboxV1Error::NotCanonical,
            "get: {what}"
        );
    }
    for (what, mut body) in refusals {
        body.push(UNREADABLE);
        assert_eq!(
            decode_response_error(&envelope(READ_INTRO_TAG, &body)),
            MailboxV1Error::NotCanonical,
            "intro read: {what}"
        );
    }
}

#[test]
fn an_unknown_field_after_the_blob_limit_of_entries_is_refused_not_skipped() {
    // Protobuf skips an unknown field; the walk does not, so the entries it
    // counts are the only content of the body.
    let mut body = entries(BLOB, &[1], MAX_GET_BLOBS);
    body.extend(entries(0x1a, &[7; 100], 1));
    assert_eq!(
        decode_response_error(&envelope(GET_TAG, &body)),
        MailboxV1Error::NotCanonical
    );
}

#[test]
fn an_entry_longer_than_the_body_or_without_a_length_is_malformed() {
    for tail in [
        vec![BLOB],
        vec![BLOB, 0x05, 1, 2],
        vec![BLOB, 0x80],
        [vec![BLOB], vec![0xff; 11]].concat(),
    ] {
        let mut body = entries(BLOB, &[1], 2);
        body.extend(tail);
        for tag in [GET_TAG, READ_INTRO_TAG] {
            assert_eq!(
                decode_response_error(&envelope(tag, &body)),
                MailboxV1Error::Malformed,
                "{body:?}"
            );
        }
    }
}

#[test]
fn an_entry_with_a_padded_length_is_not_canonical() {
    // Length 1 spelled 0x81 0x00.
    let body = vec![BLOB, 0x81, 0x00, 1];
    assert_eq!(
        decode_response_error(&envelope(GET_TAG, &body)),
        MailboxV1Error::NotCanonical
    );
}

#[test]
fn a_padded_entry_ends_the_walk_before_the_entries_after_it() {
    // The entries and the unreadable byte after the padded one make protobuf
    // say `Malformed`, so `NotCanonical` can only come from the walk stopping
    // at the padded entry (a walk that ignored its refusal would go on to
    // count, and protobuf would read the rest).
    let mut body = vec![BLOB, 0x81, 0x00, 1];
    body.extend(entries(BLOB, &[], 1000));
    body.push(UNREADABLE);
    for tag in [GET_TAG, READ_INTRO_TAG] {
        assert_eq!(
            decode_response_error(&envelope(tag, &body)),
            MailboxV1Error::NotCanonical
        );
    }
}

#[test]
fn a_body_cut_at_any_byte_never_panics_and_is_malformed_inside_an_entry() {
    let mut body = entries(BLOB, &[1, 2, 3], 3);
    body.extend(entries(NAME, &name(), 3));
    let entry_ends: Vec<usize> = (1..=3)
        .map(|n| n * 5)
        .chain((1..=3).map(|n| 15 + n * (2 + INTRO_BLOB_NAME_BYTES)))
        .collect();
    for cut in 0..=body.len() {
        let result = Response::decode(&envelope(READ_INTRO_TAG, &body[..cut]));
        if cut == 0 || entry_ends.contains(&cut) {
            continue;
        }
        assert_eq!(result, Err(MailboxV1Error::Malformed), "cut at {cut}");
    }
}

#[test]
fn a_second_body_after_a_blob_response_is_refused_before_protobuf_reads_it() {
    for first in [
        envelope(GET_TAG, &entries(BLOB, &[1], 1)),
        envelope(READ_INTRO_TAG, &[]),
    ] {
        let mut bytes = first;
        bytes.extend(envelope(GET_TAG, &entries(BLOB, &[], 100_000)));
        for input in [bytes.clone(), with_unreadable_tail(&bytes)] {
            assert_eq!(decode_response_error(&input), MailboxV1Error::NotCanonical);
        }
    }
}

#[test]
fn an_envelope_that_is_not_a_blob_response_is_not_walked() {
    // The first byte is the tag of a put response, which has no entries.
    // Walked, the 100 blob entries inside would end at `TooManyBlobs`;
    // instead protobuf skips them as unknown fields and the cap of a small
    // response refuses the body.
    let body = entries(BLOB, &[], 100);
    let bytes = envelope(0x0a, &body);
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_SMALL_RESPONSE_BYTES
        }
    );
}

/// `bytes` with one unreadable byte at the end.
pub(super) fn with_unreadable_tail(bytes: &[u8]) -> Vec<u8> {
    let mut tailed = bytes.to_vec();
    tailed.push(UNREADABLE);
    tailed
}
