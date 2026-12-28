// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the block protocol on the wire (ADR 0009 section 2.9). The frozen
//! requests are written out by hand from the layout, never by the code under
//! test.

use std::num::NonZeroU64;

use super::*;
use crate::object_manifest::{BlockSize, OBJECT_MANIFEST_BYTES, TreeRoot};

/// The object root `00 01 .. 1f`.
const ROOT: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// The request for the manifest of [`ROOT`].
const MANIFEST_REQUEST: [u8; 33] = [
    0x01, //
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// The request for 16 blocks of [`ROOT`] from block 258.
const RANGE_REQUEST: [u8; 42] = [
    0x02, //
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, //
    0x10,
];

/// [`RANGE_REQUEST`] with another first block and number of blocks.
fn range_request(first: [u8; 8], count: u8) -> [u8; 42] {
    let mut bytes = RANGE_REQUEST;
    bytes[33..41].copy_from_slice(&first);
    bytes[41] = count;
    bytes
}

/// The refusal of a request because of its range.
fn refused(error: RangeError) -> Result<BlockRequest, RequestError> {
    Err(RequestError::Range(error))
}

fn manifest(block_size_log2: u8, object_len: u64) -> ObjectManifest {
    ObjectManifest::new(
        BlockSize::from_log2(block_size_log2).expect("a block size"),
        NonZeroU64::new(object_len).expect("a length"),
        TreeRoot::new([0x5a; OBJECT_HASH_BYTES]),
    )
}

/// The verdict on `count` blocks from block `first` of an object.
fn verdict(first: u64, count: u8, manifest: &ObjectManifest) -> Result<(), RangeError> {
    BlockRange::new(first, count)?.check_against(manifest)
}

#[test]
fn frozen_requests_encode_and_decode() {
    let range = BlockRange::new(258, 16).expect("a range");
    for (request, frozen) in [
        (
            BlockRequest::Range(ObjectRoot::new(ROOT), range),
            &RANGE_REQUEST[..],
        ),
        (
            BlockRequest::Manifest(ObjectRoot::new(ROOT)),
            &MANIFEST_REQUEST[..],
        ),
    ] {
        assert_eq!(request.encode(), frozen);
        assert_eq!(BlockRequest::decode(frozen), Ok(request));
        assert_eq!(*request.object().as_bytes(), ROOT);

        // Every other length is refused, also the one of the other kind.
        let mut longer = frozen.to_vec();
        longer.push(0);
        assert_eq!(
            BlockRequest::decode(&longer),
            Err(RequestError::Length(frozen.len() + 1))
        );
        for len in 1..frozen.len() {
            assert_eq!(
                BlockRequest::decode(&frozen[..len]),
                Err(RequestError::Length(len))
            );
        }
    }
    assert_eq!((range.first(), range.count(), range.end()), (258, 16, 274));
    assert_eq!(PROTOCOL_NAME, "/pigeon/blocks/1");
}

#[test]
fn count_0_and_65_are_refused_1_and_64_pass() {
    let first = 258_u64.to_be_bytes();
    for (count, error) in [
        (0, RangeError::Empty),
        (65, RangeError::TooManyBlocks(65)),
        (255, RangeError::TooManyBlocks(255)),
    ] {
        assert_eq!(BlockRange::new(258, count), Err(error));
        assert_eq!(
            BlockRequest::decode(&range_request(first, count)),
            refused(error)
        );
    }
    for count in [1, 64] {
        let range = BlockRange::new(258, count).expect("a range");
        assert_eq!(range.count(), count);
        assert_eq!(
            BlockRequest::decode(&range_request(first, count)),
            Ok(BlockRequest::Range(ObjectRoot::new(ROOT), range))
        );
    }
}

#[test]
fn first_plus_count_may_not_overflow() {
    for (first, count) in [(u64::MAX, 1), (u64::MAX - 1, 2), (u64::MAX - 63, 64)] {
        assert_eq!(
            BlockRange::new(first, count),
            Err(RangeError::Overflow),
            "{count} blocks from {first}"
        );
        assert_eq!(
            BlockRequest::decode(&range_request(first.to_be_bytes(), count)),
            refused(RangeError::Overflow)
        );
    }
    for (first, count) in [(u64::MAX - 1, 1), (u64::MAX - 64, 64)] {
        let range = BlockRange::new(first, count).expect("an end that is a number");
        assert_eq!(range.end(), u64::MAX);
    }
}

#[test]
fn a_range_is_at_most_4_mib_at_every_block_size() {
    for (block_size_log2, most) in [(16, 64), (17, 32), (18, 16), (19, 8), (20, 4)] {
        let manifest = manifest(block_size_log2, 1 << 40);
        assert_eq!(
            verdict(0, most, &manifest),
            Ok(()),
            "2^{block_size_log2}: {most}"
        );
        let refusal = if most == 64 {
            RangeError::TooManyBlocks(65)
        } else {
            RangeError::TooManyBytes
        };
        assert_eq!(
            verdict(0, most + 1, &manifest),
            Err(refusal),
            "2^{block_size_log2}: {}",
            most + 1
        );
    }
    // The last block counts as a whole one, so the rule needs no lengths.
    let short_end = manifest(20, (4 << 20) + 1);
    assert_eq!(verdict(0, 5, &short_end), Err(RangeError::TooManyBytes));
    assert_eq!(verdict(1, 4, &short_end), Ok(()));
}

#[test]
fn a_range_ends_with_the_object() {
    // 2 blocks and one byte: 3 blocks.
    let three = manifest(16, 131_073);
    for (first, count) in [(0, 3), (1, 2), (2, 1)] {
        assert_eq!(verdict(first, count, &three), Ok(()), "{first}, {count}");
    }
    for (first, count) in [(0, 4), (2, 2), (3, 1), (u64::MAX - 1, 1)] {
        assert_eq!(
            verdict(first, count, &three),
            Err(RangeError::PastObject),
            "{first}, {count}"
        );
    }
    let largest = manifest(16, u64::MAX);
    assert_eq!(verdict((1 << 48) - 64, 64, &largest), Ok(()));
    assert_eq!(
        verdict((1 << 48) - 63, 64, &largest),
        Err(RangeError::PastObject)
    );
}

#[test]
fn kinds_0_3_and_255_are_refused() {
    for kind in [0x00, 0x03, 0xff] {
        assert_eq!(RequestKind::from_byte(kind), None, "{kind}");
        // The kind is read before the length, so every length is refused alike.
        for frozen in [&MANIFEST_REQUEST[..], &RANGE_REQUEST[..], &[0; 1][..]] {
            let mut bytes = frozen.to_vec();
            bytes[0] = kind;
            assert_eq!(
                BlockRequest::decode(&bytes),
                Err(RequestError::UnknownKind),
                "{kind}"
            );
        }
    }
    assert_eq!(BlockRequest::decode(&[]), Err(RequestError::UnknownKind));
    for (byte, kind, len) in [
        (0x01, RequestKind::Manifest, 33),
        (0x02, RequestKind::Range, 42),
    ] {
        assert_eq!(RequestKind::from_byte(byte), Some(kind));
        assert_eq!((kind.as_byte(), kind.request_len()), (byte, len));
    }
}

#[test]
fn answer_codes_are_a_closed_list() {
    for (byte, code) in [
        (0x00, AnswerCode::Follows),
        (0x01, AnswerCode::Busy),
        (0x02, AnswerCode::NotUnderstood),
        (0x03, AnswerCode::Unavailable),
        (0x04, AnswerCode::BadRange),
    ] {
        assert_eq!(AnswerCode::from_byte(byte), Some(code));
        assert_eq!(code.as_byte(), byte);
    }
    for byte in 0x05..=0xff {
        assert_eq!(AnswerCode::from_byte(byte), None, "{byte}");
    }
}

#[test]
fn the_caps_are_the_sums_of_their_parts() {
    assert_eq!(RANGE_REQUEST_BYTES, 42);
    assert_eq!(MANIFEST_REQUEST_BYTES, 33);
    assert_eq!(MAX_RANGE_BLOCKS, 64);
    assert_eq!(MAX_RANGE_BYTES, 4_194_304);
    // 1 + 48 x 32 + 1 MiB.
    assert_eq!(MAX_BLOCK_ANSWER_BYTES, 1_050_113);
    // 64 x (1 + 48 x 32) + 4 MiB.
    assert_eq!(MAX_RANGE_ANSWER_BYTES, 4_292_672);

    // 100 GiB: the manifest, then the codes and the proofs of 16 blocks.
    let hundred_gib = manifest(18, 100 << 30);
    let beside_the_blocks = OBJECT_MANIFEST_BYTES + 16 * (1 + hundred_gib.proof_len(0));
    assert_eq!(beside_the_blocks, 9_786);
}

#[test]
fn a_request_in_a_log_shows_four_bytes_of_the_root() {
    let object = ObjectRoot::new(ROOT);
    let range = BlockRange::new(258, 16).expect("a range");
    for request in [
        BlockRequest::Manifest(object),
        BlockRequest::Range(object, range),
    ] {
        let text = format!("{request:?}");
        assert!(text.contains("00010203.."), "{text}");
        assert!(!text.contains("0001020304"), "{text}");
        assert!(!text.contains("04050607"), "{text}");
    }
}
