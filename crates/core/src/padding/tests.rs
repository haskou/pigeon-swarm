// SPDX-License-Identifier: AGPL-3.0-only
//! The two padding layouts (ADR 0011 section 2.6): version 2 for plain ratchet
//! messages, with fresh bytes from the real operating-system generator in the
//! first block, and version 1 for session-starting frames. Each reader accepts
//! only its own version and one canonical form; nothing is planted.

use pigeon_crypto::random::padding_fresh::PADDING_FRESH_BYTES;

use super::*;

/// The offsets of the fresh bytes in a plain ratchet padded plaintext.
const FRESH: std::ops::Range<usize> = SESSION_START_HEADER_BYTES..RATCHET_HEADER_BYTES;

/// `payload` in the version 2 layout at `size`, with `fresh` as its fresh
/// bytes: a valid layout in any bucket, also one larger than the writer picks.
fn ratchet_padded_to(payload: &[u8], size: usize, fresh: u8) -> Vec<u8> {
    let mut padded = vec![PADDING_VERSION_RATCHET];
    padded.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    padded.resize(RATCHET_HEADER_BYTES, fresh);
    padded.extend_from_slice(payload);
    padded.resize(size, 0);
    padded
}

/// `frame` in the version 1 layout at `size`.
fn session_start_padded_to(frame: &[u8], size: usize) -> Vec<u8> {
    let mut padded = vec![PADDING_VERSION_SESSION_START];
    padded.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_be_bytes());
    padded.extend_from_slice(frame);
    padded.resize(size, 0);
    padded
}

// Version 2, plain ratchet: the fresh bytes.

#[test]
fn two_ratchet_paddings_of_one_payload_differ_only_in_the_fresh_bytes() {
    let payload = vec![0x5A_u8; 54];
    let first = pad_ratchet(&payload).unwrap();
    let second = pad_ratchet(&payload).unwrap();
    assert_eq!(first.len(), second.len());
    assert_eq!(first[..FRESH.start], second[..FRESH.start]);
    assert_eq!(first[FRESH.end..], second[FRESH.end..]);
    // Two independent 88-bit draws are equal with a chance of about 2^-88.
    assert!(
        first[FRESH] != second[FRESH],
        "each padding draws its own fresh bytes"
    );
    assert_eq!(&first[RATCHET_HEADER_BYTES..][..payload.len()], payload);
}

#[test]
fn the_fresh_bytes_sit_at_offsets_5_to_16() {
    assert_eq!(SESSION_START_HEADER_BYTES, 5);
    assert_eq!(PADDING_FRESH_BYTES, 11);
    assert_eq!(RATCHET_HEADER_BYTES, 16, "the header is one AES block");
    let payload = b"the payload starts after the first block";
    let padded = pad_ratchet(payload).unwrap();
    assert_eq!(padded[0], 2, "padding version 2");
    assert_eq!(
        padded[1..5],
        u32::try_from(payload.len()).unwrap().to_be_bytes()
    );
    assert_eq!(&padded[16..16 + payload.len()], payload);
    assert!(padded[16 + payload.len()..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_ratchet_reader_refuses_the_session_start_version() {
    let mut downgraded = pad_ratchet(b"x").unwrap();
    downgraded[0] = 1;
    assert_eq!(
        unpad_ratchet(&downgraded),
        Err(PaddingError::UnknownVersion)
    );
    // A real session-starting plaintext, in a size the ratchet reader knows.
    let session_start = pad_session_start(b"frame").unwrap();
    assert_eq!(
        unpad_ratchet(&session_start),
        Err(PaddingError::UnknownVersion)
    );
}

#[test]
fn the_session_start_reader_refuses_the_ratchet_version() {
    let mut relabelled = pad_session_start(b"frame").unwrap();
    relabelled[0] = 2;
    assert_eq!(
        unpad_session_start(&relabelled),
        Err(PaddingError::UnknownVersion)
    );
    // A real ratchet layout at the session-starting floor.
    let ratchet = ratchet_padded_to(&[7_u8; 2_000], SESSION_START_PADDED_BYTES, 0xA5);
    assert_eq!(unpad_ratchet(&ratchet).unwrap(), [7_u8; 2_000].as_slice());
    assert_eq!(
        unpad_session_start(&ratchet),
        Err(PaddingError::UnknownVersion)
    );
}

#[test]
fn the_ratchet_reader_accepts_any_fresh_bytes() {
    let payload = b"any fresh bytes";
    for fresh in [0x00_u8, 0xFF] {
        let mut padded = pad_ratchet(payload).unwrap();
        padded[FRESH].fill(fresh);
        assert_eq!(
            unpad_ratchet(&padded).unwrap(),
            payload.as_slice(),
            "fresh bytes {fresh:#04x}"
        );
    }
}

#[test]
fn the_largest_ratchet_payload_is_eleven_bytes_below_the_largest_session_start_payload() {
    assert_eq!(MAX_RATCHET_PAYLOAD_BYTES, 258_032);
    assert_eq!(MAX_SESSION_START_PAYLOAD_BYTES, 258_043);
    assert_eq!(
        MAX_SESSION_START_PAYLOAD_BYTES - MAX_RATCHET_PAYLOAD_BYTES,
        PADDING_FRESH_BYTES
    );
}

/// A frozen plain ratchet plaintext: version 2, length 3, eleven fixed fresh
/// bytes, the payload `abc`; the zero tail up to 1 024 bytes is added by
/// [`frozen_ratchet_vector`].
const FROZEN_RATCHET_HEADER_AND_PAYLOAD: [u8; 19] = [
    0x02, 0x00, 0x00, 0x00, 0x03, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB,
    b'a', b'b', b'c',
];

fn frozen_ratchet_vector() -> Vec<u8> {
    let mut padded = FROZEN_RATCHET_HEADER_AND_PAYLOAD.to_vec();
    padded.resize(PADDED_PLAINTEXT_BYTES[0], 0);
    padded
}

#[test]
fn the_frozen_ratchet_vector_unpads_to_its_payload() {
    let frozen = frozen_ratchet_vector();
    assert_eq!(unpad_ratchet(&frozen).unwrap(), b"abc");
    // The writer makes the same bytes, except the fresh ones.
    let written = pad_ratchet(b"abc").unwrap();
    assert_eq!(written.len(), frozen.len());
    assert_eq!(written[..FRESH.start], frozen[..FRESH.start]);
    assert_eq!(written[FRESH.end..], frozen[FRESH.end..]);
}

#[test]
fn ratchet_header_and_pad_ratchet_agree() {
    for length in [0, 1, 1_008, 1_009, MAX_RATCHET_PAYLOAD_BYTES] {
        let payload = vec![3_u8; length];
        let padded = pad_ratchet(&payload).unwrap();
        let header = ratchet_header(length).unwrap();
        assert_eq!(header[..FRESH.start], padded[..FRESH.start], "{length}");
        assert_eq!(ratchet_padded_size(length).unwrap(), padded.len());
    }
    assert!(
        ratchet_header(1).unwrap()[FRESH] != ratchet_header(1).unwrap()[FRESH],
        "each header draws its own fresh bytes"
    );
    assert_eq!(
        ratchet_header(MAX_RATCHET_PAYLOAD_BYTES + 1),
        Err(PaddingError::PayloadTooLarge)
    );
    assert_eq!(
        ratchet_padded_size(MAX_RATCHET_PAYLOAD_BYTES + 1),
        Err(PaddingError::PayloadTooLarge)
    );
}

// Version 2, plain ratchet: sizes and the canonical form.

#[test]
fn a_small_payload_gets_the_smallest_size() {
    let padded = pad_ratchet(b"hello").unwrap();
    assert_eq!(padded.len(), PADDED_PLAINTEXT_BYTES[0]);
    assert_eq!(unpad_ratchet(&padded).unwrap(), b"hello");
}

#[test]
fn an_empty_payload_still_fills_a_size() {
    let padded = pad_ratchet(&[]).unwrap();
    assert_eq!(padded.len(), PADDED_PLAINTEXT_BYTES[0]);
    assert_eq!(unpad_ratchet(&padded).unwrap(), b"");
}

#[test]
fn each_boundary_ratchet_payload_picks_the_expected_size() {
    for (index, size) in PADDED_PLAINTEXT_BYTES.iter().enumerate() {
        let fits = vec![7_u8; size - RATCHET_HEADER_BYTES];
        let padded = pad_ratchet(&fits).unwrap();
        assert_eq!(padded.len(), *size, "largest payload of size {index}");
        assert_eq!(unpad_ratchet(&padded).unwrap(), fits.as_slice());
        if let Some(next) = PADDED_PLAINTEXT_BYTES.get(index + 1) {
            let one_more = vec![7_u8; size - RATCHET_HEADER_BYTES + 1];
            assert_eq!(
                pad_ratchet(&one_more).unwrap().len(),
                *next,
                "one byte more"
            );
        }
    }
}

#[test]
fn a_payload_past_the_largest_ratchet_size_is_refused() {
    let too_big = vec![0_u8; MAX_RATCHET_PAYLOAD_BYTES + 1];
    assert_eq!(too_big.len(), 258_033);
    assert_eq!(pad_ratchet(&too_big), Err(PaddingError::PayloadTooLarge));
}

#[test]
fn a_plaintext_of_another_size_is_refused() {
    let mut padded = pad_ratchet(b"x").unwrap();
    padded.pop();
    assert_eq!(unpad_ratchet(&padded), Err(PaddingError::NotAPaddedSize));
    assert_eq!(unpad_ratchet(&[]), Err(PaddingError::NotAPaddedSize));
}

#[test]
fn an_unknown_version_is_refused() {
    for version in [0_u8, 3, 0xFF] {
        let mut padded = pad_ratchet(b"x").unwrap();
        padded[0] = version;
        assert_eq!(
            unpad_ratchet(&padded),
            Err(PaddingError::UnknownVersion),
            "version {version}"
        );
    }
}

#[test]
fn a_length_past_the_padded_is_refused() {
    let mut padded = pad_ratchet(b"x").unwrap();
    padded[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(unpad_ratchet(&padded), Err(PaddingError::LengthOutOfRange));
}

#[test]
fn a_bucket_larger_than_the_payload_needs_is_refused() {
    for larger in &PADDED_PLAINTEXT_BYTES[1..] {
        let padded = ratchet_padded_to(b"short", *larger, 0x11);
        assert_eq!(unpad_ratchet(&padded), Err(PaddingError::NonMinimalSize));
    }
    // The control: the smallest size holds the same payload.
    assert_eq!(
        unpad_ratchet(&ratchet_padded_to(
            b"short",
            PADDED_PLAINTEXT_BYTES[0],
            0x11
        ))
        .unwrap(),
        b"short"
    );
}

#[test]
fn a_ratchet_payload_one_byte_past_a_size_is_accepted_in_the_next_size_only() {
    // One byte too long for 13 KiB with the 16-byte header, short enough with
    // a 5-byte one: only the ratchet header decides the smallest size.
    let payload = vec![7_u8; PADDED_PLAINTEXT_BYTES[1] - RATCHET_HEADER_BYTES + 1];
    let padded = pad_ratchet(&payload).unwrap();
    assert_eq!(padded.len(), PADDED_PLAINTEXT_BYTES[2]);
    assert_eq!(unpad_ratchet(&padded).unwrap(), payload.as_slice());
    let in_the_smaller =
        ratchet_padded_to(&payload[..payload.len() - 1], PADDED_PLAINTEXT_BYTES[1], 0);
    assert_eq!(
        unpad_ratchet(&in_the_smaller).unwrap(),
        &payload[..payload.len() - 1]
    );
    let larger = ratchet_padded_to(&payload, PADDED_PLAINTEXT_BYTES[3], 0x22);
    assert_eq!(unpad_ratchet(&larger), Err(PaddingError::NonMinimalSize));
}

#[test]
fn non_zero_padding_is_refused() {
    let mut padded = pad_ratchet(b"x").unwrap();
    let last = padded.len() - 1;
    padded[last] = 1;
    assert_eq!(unpad_ratchet(&padded), Err(PaddingError::NonZeroPadding));
    // The first byte after the payload counts too.
    let mut right_after = pad_ratchet(b"x").unwrap();
    right_after[RATCHET_HEADER_BYTES + 1] = 1;
    assert_eq!(
        unpad_ratchet(&right_after),
        Err(PaddingError::NonZeroPadding)
    );
}

// Version 1, session-starting.

#[test]
fn a_session_start_padding_has_no_fresh_bytes() {
    let frame = b"a session-starting frame";
    let first = pad_session_start(frame).unwrap();
    let second = pad_session_start(frame).unwrap();
    assert_eq!(first[0], 1, "padding version 1");
    assert!(
        first == second,
        "two paddings of one frame are byte-identical"
    );
    assert_eq!(
        first[1..5],
        u32::try_from(frame.len()).unwrap().to_be_bytes()
    );
    assert_eq!(&first[5..5 + frame.len()], frame);
    assert_eq!(
        first,
        session_start_padded_to(frame, SESSION_START_PADDED_BYTES)
    );
}

#[test]
fn a_session_start_never_pads_below_the_16_kib_bucket() {
    let padded = pad_session_start(b"short").unwrap();
    assert_eq!(padded.len(), SESSION_START_PADDED_BYTES);
    assert_eq!(unpad_session_start(&padded).unwrap(), b"short");
    // The control: the plain ratchet padding picks the smallest size.
    assert_eq!(
        pad_ratchet(b"short").unwrap().len(),
        PADDED_PLAINTEXT_BYTES[0]
    );
}

#[test]
fn a_session_start_goes_in_the_smallest_bucket_that_holds_it_above_the_floor() {
    for (index, size) in PADDED_PLAINTEXT_BYTES.iter().enumerate().skip(1) {
        let fits = vec![7_u8; size - SESSION_START_HEADER_BYTES];
        assert_eq!(
            pad_session_start(&fits).unwrap().len(),
            *size,
            "edge {index}"
        );
        if let Some(next) = PADDED_PLAINTEXT_BYTES.get(index + 1) {
            let one_more = vec![7_u8; size - SESSION_START_HEADER_BYTES + 1];
            assert_eq!(pad_session_start(&one_more).unwrap().len(), *next);
        }
    }
    let too_big = vec![0_u8; MAX_SESSION_START_PAYLOAD_BYTES + 1];
    assert_eq!(
        pad_session_start(&too_big),
        Err(PaddingError::PayloadTooLarge)
    );
}

#[test]
fn a_session_start_plaintext_in_the_smallest_size_is_refused() {
    let small = session_start_padded_to(b"short", PADDED_PLAINTEXT_BYTES[0]);
    assert_eq!(
        unpad_session_start(&small),
        Err(PaddingError::BelowSessionStartBucket)
    );
    // Other malformed sizes keep their own error.
    assert_eq!(unpad_session_start(&[]), Err(PaddingError::NotAPaddedSize));
}

#[test]
fn a_session_start_in_a_bucket_above_the_smallest_one_above_the_floor_is_refused() {
    let larger = session_start_padded_to(b"short", PADDED_PLAINTEXT_BYTES[2]);
    assert_eq!(
        unpad_session_start(&larger),
        Err(PaddingError::NonMinimalSize)
    );
    // The floor itself is the smallest size for a short frame.
    let at_floor = session_start_padded_to(b"short", SESSION_START_PADDED_BYTES);
    assert_eq!(unpad_session_start(&at_floor).unwrap(), b"short");
}

// Version 2 through an intro queue: the 16 KiB floor (spec section 4.5.8).

#[test]
fn an_intro_ratchet_message_is_never_below_the_16_kib_bucket() {
    for length in [0, 1, 54, 1000, 13 * 1024 - RATCHET_HEADER_BYTES] {
        assert_eq!(
            ratchet_intro_padded_size(length).unwrap(),
            SESSION_START_PADDED_BYTES,
            "payload of {length} bytes"
        );
    }
    // Above the floor the size is the ordinary one.
    let above = 13 * 1024;
    assert_eq!(
        ratchet_intro_padded_size(above).unwrap(),
        ratchet_padded_size(above).unwrap()
    );
}

#[test]
fn the_intro_reader_refuses_the_mailbox_size_and_the_mailbox_reader_refuses_the_intro_size() {
    let small = ratchet_padded_to(b"short", PADDED_PLAINTEXT_BYTES[0], 7);
    let intro = ratchet_padded_to(b"short", SESSION_START_PADDED_BYTES, 7);
    assert_eq!(unpad_ratchet(&small).unwrap(), b"short");
    assert_eq!(
        unpad_ratchet_intro(&small),
        Err(PaddingError::NonMinimalSize)
    );
    assert_eq!(unpad_ratchet_intro(&intro).unwrap(), b"short");
    assert_eq!(unpad_ratchet(&intro), Err(PaddingError::NonMinimalSize));
}
