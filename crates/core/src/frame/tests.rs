// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the first-message frame: one frozen vector for the layout (ADR 0012
//! AG9), then every rule the reader enforces and one test per refusal.

use super::*;

const BINDING_BYTE: u8 = 0xAB;

fn binding() -> SessionBinding {
    SessionBinding::from_bytes(&[BINDING_BYTE; SIGNATURE_LEN]).unwrap()
}

/// The frozen vector of version 1, written out byte by byte: the version, 64
/// binding bytes, a 3-byte record, a 2-byte record and a 2-byte payload.
fn vector() -> Vec<u8> {
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(&[BINDING_BYTE; 64]);
    bytes.extend_from_slice(&[0, 0, 0, 3, 0x0A, 0x0B, 0x0C]);
    bytes.extend_from_slice(&[0, 0, 0, 2, 0x0D, 0x0E]);
    bytes.extend_from_slice(b"hi");
    bytes
}

#[test]
fn the_frozen_vector_is_what_encode_writes() {
    let frame = encode(&binding(), &[0x0A, 0x0B, 0x0C], &[0x0D, 0x0E], b"hi").unwrap();
    assert_eq!(frame.as_slice(), vector().as_slice());
    assert_eq!(FRAME_VERSION, 1);
}

#[test]
fn the_frozen_vector_is_read_back_field_by_field() {
    let bytes = vector();
    let layout = FrameLayout::locate(&bytes).unwrap();
    assert_eq!(
        super::binding(&bytes).unwrap().as_bytes(),
        &[BINDING_BYTE; 64]
    );
    assert_eq!(layout.identity_doc(&bytes), [0x0A, 0x0B, 0x0C]);
    assert_eq!(layout.device_list(&bytes), [0x0D, 0x0E]);
    assert_eq!(layout.payload(&bytes), b"hi");
}

#[test]
fn the_overhead_is_the_73_bytes_of_the_adr() {
    assert_eq!(FRAME_OVERHEAD_BYTES, 73);
    let frame = encode(&binding(), &[1], &[2], &[]).unwrap();
    assert_eq!(frame.len(), FRAME_OVERHEAD_BYTES + 2);
}

#[test]
fn an_empty_payload_is_a_frame() {
    let frame = encode(&binding(), &[1], &[2], &[]).unwrap();
    let layout = FrameLayout::locate(&frame).unwrap();
    assert_eq!(layout.payload(&frame), &[] as &[u8]);
}

#[test]
fn a_frame_without_the_binding_is_refused() {
    let bytes = vector();
    // Anything that stops before the 64 binding bytes is not a frame.
    for length in 0..=64 {
        assert_eq!(
            FrameLayout::locate(&bytes[..length]).err(),
            Some(FrameError::Truncated),
            "length {length}"
        );
    }
    // A version byte followed directly by a record is not a frame either: the
    // record's bytes would be read as the binding and the real records are
    // short, so the frame runs out.
    let mut without = vec![FRAME_VERSION];
    without.extend_from_slice(&[0, 0, 0, 3, 0x0A, 0x0B, 0x0C]);
    without.extend_from_slice(&[0, 0, 0, 2, 0x0D, 0x0E]);
    assert_eq!(
        FrameLayout::locate(&without).err(),
        Some(FrameError::Truncated)
    );
}

#[test]
fn an_unknown_version_is_refused() {
    for version in [0_u8, 2, 255] {
        let mut bytes = vector();
        bytes[0] = version;
        assert_eq!(
            FrameLayout::locate(&bytes).err(),
            Some(FrameError::UnknownVersion),
            "version {version}"
        );
    }
}

#[test]
fn a_missing_length_prefix_or_record_is_refused() {
    let bytes = vector();
    // After the binding (65 bytes): nothing, half a prefix, a prefix without
    // its record, a record cut short, then the same for the second record. At
    // 78 bytes the frame is complete with an empty payload.
    for length in [65, 67, 69, 71, 72, 74, 76, 77] {
        assert_eq!(
            FrameLayout::locate(&bytes[..length]).err(),
            Some(FrameError::Truncated),
            "length {length}"
        );
    }
}

#[test]
fn an_empty_record_is_refused() {
    let mut first = vector();
    first[65..69].copy_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        FrameLayout::locate(&first).err(),
        Some(FrameError::EmptyRecord)
    );
    let mut second = vec![FRAME_VERSION];
    second.extend_from_slice(&[BINDING_BYTE; 64]);
    second.extend_from_slice(&[0, 0, 0, 1, 7, 0, 0, 0, 0]);
    assert_eq!(
        FrameLayout::locate(&second).err(),
        Some(FrameError::EmptyRecord)
    );
}

#[test]
fn a_record_over_its_limit_is_refused_before_it_is_sliced() {
    let declared = u32::try_from(MAX_RECORD_BYTES + 1).unwrap();
    let mut bytes = vec![FRAME_VERSION];
    bytes.extend_from_slice(&[BINDING_BYTE; 64]);
    bytes.extend_from_slice(&declared.to_be_bytes());
    // The bytes of the record are not even there: the limit is what refuses it.
    assert_eq!(
        FrameLayout::locate(&bytes).err(),
        Some(FrameError::RecordTooLarge)
    );
    bytes[65..69].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        FrameLayout::locate(&bytes).err(),
        Some(FrameError::RecordTooLarge)
    );
}

#[test]
fn a_record_in_the_old_gap_below_the_message_cap_is_refused() {
    for len in [MAX_RECORD_BYTES + 1, 64 * 1024] {
        let record = vec![5_u8; len];
        assert_eq!(
            encode(&binding(), &record, &[1], b"x").err(),
            Some(FrameError::RecordTooLarge),
            "record of {len} bytes"
        );
    }
}

#[test]
fn a_record_at_its_limit_is_accepted() {
    let record = vec![5_u8; MAX_RECORD_BYTES];
    let frame = encode(&binding(), &record, &[1], b"x").unwrap();
    let layout = FrameLayout::locate(&frame).unwrap();
    assert_eq!(layout.identity_doc(&frame).len(), MAX_RECORD_BYTES);
}

#[test]
fn a_frame_past_the_largest_payload_is_refused_before_it_is_read() {
    let mut bytes = vector();
    bytes.resize(MAX_FRAME_BYTES + 1, 0);
    assert_eq!(
        FrameLayout::locate(&bytes).err(),
        Some(FrameError::FrameTooLarge)
    );
    bytes.truncate(MAX_FRAME_BYTES);
    assert!(FrameLayout::locate(&bytes).is_ok());
}

#[test]
fn encode_refuses_what_the_reader_would_refuse() {
    assert_eq!(
        encode(&binding(), &[], &[1], b"x").err(),
        Some(FrameError::EmptyRecord)
    );
    assert_eq!(
        encode(&binding(), &[1], &[], b"x").err(),
        Some(FrameError::EmptyRecord)
    );
    let too_big = vec![1_u8; MAX_RECORD_BYTES + 1];
    assert_eq!(
        encode(&binding(), &too_big, &[1], b"x").err(),
        Some(FrameError::RecordTooLarge)
    );
    let payload = vec![0_u8; MAX_FRAME_BYTES];
    assert_eq!(
        encode(&binding(), &[1], &[2], &payload).err(),
        Some(FrameError::FrameTooLarge)
    );
}

#[test]
fn a_frame_has_one_encoding() {
    // Whatever the reader accepts, rebuilding it from the fields it found gives
    // the same bytes: there is no second way to write one frame.
    let mut frames = vec![vector()];
    frames.push(
        encode(&binding(), &[9; 300], &[8; 70], &[7; 1000])
            .unwrap()
            .to_vec(),
    );
    frames.push(encode(&binding(), &[1], &[2], &[]).unwrap().to_vec());
    for bytes in frames {
        let layout = FrameLayout::locate(&bytes).unwrap();
        let rebuilt = encode(
            &super::binding(&bytes).unwrap(),
            layout.identity_doc(&bytes),
            layout.device_list(&bytes),
            layout.payload(&bytes),
        )
        .unwrap();
        assert_eq!(rebuilt.as_slice(), bytes.as_slice());
    }
}
