// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance and planted-bad files for the strict received-WebP validator
//! (card PS-337; ADR 0017 IC2, IC3, IC4 and section 2.4). Every file is built
//! from known bytes by `support`; the validator never sees a decoder.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test code, as in `crypto`

mod support;

use pigeon_image::webp::{ReceivedRole, ReceivedWebpError as Error, validate_received};
use support::{
    CHUNK_SIZE_AT, CHUNK_TAG_AT, FRAME_TAG_AT, HEIGHT_AT, PAYLOAD_AT, RIFF_SIZE_AT, START_CODE_AT,
    WIDTH_AT, fix_riff_size, key_frame_payload, riff_with_chunks, set_u16, set_u32, simple_lossy,
};

const ORIGINAL: ReceivedRole = ReceivedRole::AvatarOriginal;

fn refusal(file: &[u8], role: ReceivedRole) -> Error {
    validate_received(file, &role.limits()).expect_err("the file must be refused")
}

// ---- accepted ----

#[test]
fn every_role_accepts_a_simple_lossy_file_at_its_own_size() {
    let accepted = [
        (ReceivedRole::AvatarThumbnail, 192, 192),
        (ReceivedRole::BannerThumbnail, 768, 256),
        (ReceivedRole::AvatarOriginal, 1024, 1024),
        (ReceivedRole::BannerOriginal, 1800, 600),
        (ReceivedRole::LinkPreview, 320, 320),
        (ReceivedRole::LinkPreview, 1, 1),
    ];
    for (role, width, height) in accepted {
        let file = simple_lossy(width, height, 100);
        let validated = validate_received(&file, &role.limits())
            .unwrap_or_else(|error| panic!("{role:?} {width}x{height}: {error}"));
        assert_eq!(
            (validated.width(), validated.height()),
            (u32::from(width), u32::from(height))
        );
        assert_eq!(
            validated.decoded_bytes(),
            usize::from(width) * usize::from(height) * 3
        );
        assert_eq!(validated.bytes(), file.as_slice());
    }
}

#[test]
fn an_odd_sized_chunk_with_a_zero_pad_byte_is_accepted() {
    let file = simple_lossy(192, 192, 21);
    assert_eq!(file.len() % 2, 0, "payload 31 plus one pad byte");
    assert!(validate_received(&file, &ReceivedRole::AvatarThumbnail.limits()).is_ok());
}

#[test]
fn a_file_of_exactly_the_byte_cap_is_accepted_and_one_more_byte_is_not() {
    let cap = ReceivedRole::AvatarThumbnail.limits().maximum_file_bytes();
    let body_for_cap = cap - PAYLOAD_AT - 10;
    let at_cap = simple_lossy(192, 192, body_for_cap);
    assert_eq!(at_cap.len(), cap);
    assert!(validate_received(&at_cap, &ReceivedRole::AvatarThumbnail.limits()).is_ok());

    let over_cap = simple_lossy(192, 192, body_for_cap + 2);
    assert_eq!(
        refusal(&over_cap, ReceivedRole::AvatarThumbnail),
        Error::TooManyBytes {
            length: cap + 2,
            maximum: cap
        }
    );
}

// ---- the named refusals of the acceptance criterion ----

#[test]
fn a_lossless_vp8l_file_is_refused() {
    let file = riff_with_chunks(&[(b"VP8L", &key_frame_payload(8, 8, 20))]);
    assert_eq!(refusal(&file, ORIGINAL), Error::WrongFirstChunk(*b"VP8L"));
}

#[test]
fn an_extended_vp8x_file_is_refused_even_with_a_valid_vp8_chunk_after_it() {
    let canvas = [0u8; 10];
    let file = riff_with_chunks(&[(b"VP8X", &canvas), (b"VP8 ", &key_frame_payload(8, 8, 20))]);
    assert_eq!(refusal(&file, ORIGINAL), Error::WrongFirstChunk(*b"VP8X"));
}

#[test]
fn a_vp8x_canvas_of_16_by_16_over_an_inner_header_of_16383_is_refused() {
    // ADR 0017 section 4 corpus: the lied-inner-header file. The canvas fields
    // of VP8X are 24-bit "width minus one" and "height minus one".
    let mut canvas = [0u8; 10];
    canvas[4] = 15;
    canvas[7] = 15;
    let inner = key_frame_payload(16_383, 16_383, 20);
    let file = riff_with_chunks(&[(b"VP8X", &canvas), (b"VP8 ", &inner)]);
    assert_eq!(refusal(&file, ORIGINAL), Error::WrongFirstChunk(*b"VP8X"));
}

#[test]
fn an_alph_chunk_before_the_frame_is_refused() {
    let file = riff_with_chunks(&[
        (b"ALPH", &[0u8; 8]),
        (b"VP8 ", &key_frame_payload(8, 8, 20)),
    ]);
    assert_eq!(refusal(&file, ORIGINAL), Error::WrongFirstChunk(*b"ALPH"));
}

#[test]
fn an_alph_chunk_after_the_frame_is_refused_as_trailing_bytes() {
    let file = riff_with_chunks(&[
        (b"VP8 ", &key_frame_payload(8, 8, 20)),
        (b"ALPH", &[0u8; 8]),
    ]);
    assert_eq!(refusal(&file, ORIGINAL), Error::TrailingBytes(16));
}

#[test]
fn metadata_and_animation_chunks_after_the_frame_are_refused() {
    for tag in [b"EXIF", b"ICCP", b"XMP ", b"ANIM", b"ANMF"] {
        let file = riff_with_chunks(&[
            (b"VP8 ", &key_frame_payload(8, 8, 20)),
            (tag, &[1, 2, 3, 4]),
        ]);
        assert_eq!(
            refusal(&file, ORIGINAL),
            Error::TrailingBytes(12),
            "{tag:?}"
        );
    }
}

#[test]
fn a_second_vp8_chunk_is_refused() {
    let frame = key_frame_payload(8, 8, 20);
    let file = riff_with_chunks(&[(b"VP8 ", &frame), (b"VP8 ", &frame)]);
    assert!(matches!(refusal(&file, ORIGINAL), Error::TrailingBytes(_)));
}

#[test]
fn a_byte_after_a_consistent_riff_size_is_refused_as_trailing() {
    let mut file = simple_lossy(8, 8, 20);
    file.push(0);
    fix_riff_size(&mut file);
    assert_eq!(refusal(&file, ORIGINAL), Error::TrailingBytes(1));
}

#[test]
fn a_byte_after_the_declared_riff_size_is_refused_as_a_size_mismatch() {
    let mut file = simple_lossy(8, 8, 20);
    let declared = u32::try_from(file.len() - 8).unwrap();
    file.push(0);
    assert_eq!(
        refusal(&file, ORIGINAL),
        Error::RiffSizeMismatch {
            declared,
            length: file.len()
        }
    );
}

#[test]
fn a_riff_size_field_that_is_wrong_in_any_direction_is_refused() {
    let correct = u32::try_from(simple_lossy(8, 8, 20).len() - 8).unwrap();
    for declared in [0, 4, correct - 1, correct + 1, correct + 2, u32::MAX] {
        let mut file = simple_lossy(8, 8, 20);
        set_u32(&mut file, RIFF_SIZE_AT, declared);
        assert_eq!(
            refusal(&file, ORIGINAL),
            Error::RiffSizeMismatch {
                declared,
                length: file.len()
            }
        );
    }
}

#[test]
fn a_chunk_size_that_overruns_the_input_is_refused() {
    for size in [1000, u32::MAX] {
        let mut file = simple_lossy(8, 8, 20);
        set_u32(&mut file, CHUNK_SIZE_AT, size);
        assert_eq!(refusal(&file, ORIGINAL), Error::ChunkOverrunsInput);
    }
}

#[test]
fn a_chunk_size_below_the_real_payload_leaves_trailing_bytes() {
    let mut file = simple_lossy(8, 8, 20);
    set_u32(&mut file, CHUNK_SIZE_AT, 20);
    assert_eq!(refusal(&file, ORIGINAL), Error::TrailingBytes(10));
}

// ---- canonical padding (IC4) ----

#[test]
fn an_odd_chunk_without_a_pad_byte_is_refused() {
    let mut file = simple_lossy(8, 8, 21);
    file.pop();
    fix_riff_size(&mut file);
    assert_eq!(refusal(&file, ORIGINAL), Error::MissingPadByte);
}

#[test]
fn an_odd_chunk_with_a_non_zero_pad_byte_is_refused() {
    for pad in [1u8, 0x80, 0xff] {
        let mut file = simple_lossy(8, 8, 21);
        *file.last_mut().unwrap() = pad;
        assert_eq!(refusal(&file, ORIGINAL), Error::NonZeroPadByte);
    }
}

#[test]
fn an_odd_chunk_whose_riff_size_leaves_out_the_pad_byte_is_refused() {
    let mut file = simple_lossy(8, 8, 21);
    let without_pad = u32::try_from(file.len() - 9).unwrap();
    set_u32(&mut file, RIFF_SIZE_AT, without_pad);
    assert!(matches!(
        refusal(&file, ORIGINAL),
        Error::RiffSizeMismatch { .. }
    ));
}

#[test]
fn an_even_chunk_followed_by_a_pad_byte_is_refused() {
    let mut file = simple_lossy(8, 8, 20);
    file.push(0);
    fix_riff_size(&mut file);
    assert_eq!(refusal(&file, ORIGINAL), Error::TrailingBytes(1));
}

// ---- container identity ----

#[test]
fn a_wrong_first_chunk_tag_is_refused_with_the_tag_it_found() {
    for tag in [b"VP9 ", b"vp8 ", b"VP8\0", b"VP8!", b"\0\0\0\0"] {
        let mut file = simple_lossy(8, 8, 20);
        file[CHUNK_TAG_AT..CHUNK_TAG_AT + 4].copy_from_slice(tag);
        assert_eq!(refusal(&file, ORIGINAL), Error::WrongFirstChunk(*tag));
    }
}

#[test]
fn a_wrong_riff_magic_or_form_type_is_refused() {
    for magic in [b"RIFX", b"RF64", b"riff", b"WEBP"] {
        let mut file = simple_lossy(8, 8, 20);
        file[0..4].copy_from_slice(magic);
        assert_eq!(refusal(&file, ORIGINAL), Error::NotRiff);
    }
    for form in [b"WAVE", b"webp", b"WEBQ", b"AVI "] {
        let mut file = simple_lossy(8, 8, 20);
        file[8..12].copy_from_slice(form);
        assert_eq!(refusal(&file, ORIGINAL), Error::NotWebp);
    }
}

#[test]
fn input_shorter_than_the_container_headers_is_refused() {
    assert_eq!(refusal(&[], ORIGINAL), Error::TooShort);
    assert_eq!(refusal(&[0; 19], ORIGINAL), Error::TooShort);
    assert_eq!(
        refusal(&simple_lossy(8, 8, 20)[..19], ORIGINAL),
        Error::TooShort
    );
}

#[test]
fn zeros_and_a_png_signature_are_refused() {
    assert_eq!(refusal(&[0; 64], ORIGINAL), Error::NotRiff);
    let png = *b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0";
    assert_eq!(refusal(&png, ORIGINAL), Error::NotRiff);
}

#[test]
fn every_truncation_of_a_valid_file_is_refused() {
    for odd_body in [20, 21] {
        let file = simple_lossy(192, 192, odd_body);
        for length in 0..file.len() {
            assert!(
                validate_received(&file[..length], &ReceivedRole::AvatarThumbnail.limits())
                    .is_err(),
                "a {length}-byte prefix of a {}-byte file was accepted",
                file.len()
            );
        }
    }
}

// ---- the VP8 key frame header ----

#[test]
fn a_vp8_payload_shorter_than_a_key_frame_header_is_refused() {
    let file = riff_with_chunks(&[(b"VP8 ", &key_frame_payload(8, 8, 0)[..9])]);
    assert_eq!(refusal(&file, ORIGINAL), Error::FrameHeaderTooShort);
    let empty = riff_with_chunks(&[(b"VP8 ", &[])]);
    assert_eq!(refusal(&empty, ORIGINAL), Error::FrameHeaderTooShort);
}

#[test]
fn an_inter_frame_is_refused() {
    let mut file = simple_lossy(8, 8, 20);
    file[FRAME_TAG_AT] |= 1;
    assert_eq!(refusal(&file, ORIGINAL), Error::NotKeyFrame);
}

#[test]
fn a_bitstream_version_above_three_is_refused_and_zero_to_three_are_accepted() {
    for version in 0u8..=3 {
        let mut file = simple_lossy(8, 8, 20);
        file[FRAME_TAG_AT] = 0x10 | (version << 1);
        assert!(
            validate_received(&file, &ORIGINAL.limits()).is_ok(),
            "{version}"
        );
    }
    for version in 4u8..=7 {
        let mut file = simple_lossy(8, 8, 20);
        file[FRAME_TAG_AT] = 0x10 | (version << 1);
        assert_eq!(refusal(&file, ORIGINAL), Error::UnsupportedVersion);
    }
}

#[test]
fn a_frame_that_is_not_shown_is_refused() {
    let mut file = simple_lossy(8, 8, 20);
    file[FRAME_TAG_AT] &= !0x10;
    assert_eq!(refusal(&file, ORIGINAL), Error::FrameNotShown);
}

#[test]
fn a_wrong_start_code_is_refused_in_each_of_its_three_bytes() {
    for index in 0..3 {
        let mut file = simple_lossy(8, 8, 20);
        file[START_CODE_AT + index] ^= 0x01;
        assert_eq!(refusal(&file, ORIGINAL), Error::BadStartCode);
    }
}

#[test]
fn a_first_partition_larger_than_the_rest_of_the_payload_is_refused() {
    // Payload is 10 + 20 bytes, so 20 bytes follow the header.
    let mut at_limit = simple_lossy(8, 8, 20);
    at_limit[FRAME_TAG_AT..FRAME_TAG_AT + 3]
        .copy_from_slice(&(0x10u32 | (20 << 5)).to_le_bytes()[..3]);
    assert!(validate_received(&at_limit, &ORIGINAL.limits()).is_ok());

    let mut over = simple_lossy(8, 8, 20);
    over[FRAME_TAG_AT..FRAME_TAG_AT + 3].copy_from_slice(&(0x10u32 | (21 << 5)).to_le_bytes()[..3]);
    assert_eq!(
        refusal(&over, ORIGINAL),
        Error::FirstPartitionOverrunsPayload
    );
}

#[test]
fn a_scale_bit_in_the_width_or_the_height_is_refused() {
    for scale in [0x4000u16, 0x8000, 0xc000] {
        let mut wide = simple_lossy(8, 8, 20);
        set_u16(&mut wide, WIDTH_AT, 8 | scale);
        assert_eq!(refusal(&wide, ORIGINAL), Error::ScaleBitsSet);

        let mut tall = simple_lossy(8, 8, 20);
        set_u16(&mut tall, HEIGHT_AT, 8 | scale);
        assert_eq!(refusal(&tall, ORIGINAL), Error::ScaleBitsSet);
    }
}

#[test]
fn a_zero_width_or_height_is_refused() {
    assert_eq!(
        refusal(&simple_lossy(0, 8, 20), ORIGINAL),
        Error::ZeroDimension
    );
    assert_eq!(
        refusal(&simple_lossy(8, 0, 20), ORIGINAL),
        Error::ZeroDimension
    );
}

// ---- sizes of the role (IC2) ----

#[test]
fn a_thumbnail_of_any_other_size_than_the_role_is_refused() {
    for (width, height) in [
        (193, 192),
        (192, 193),
        (191, 192),
        (192, 191),
        (96, 96),
        (256, 192),
    ] {
        assert_eq!(
            refusal(
                &simple_lossy(width, height, 100),
                ReceivedRole::AvatarThumbnail
            ),
            Error::DimensionsOutsideRole {
                width: u32::from(width),
                height: u32::from(height)
            }
        );
    }
    assert!(matches!(
        refusal(&simple_lossy(256, 768, 100), ReceivedRole::BannerThumbnail),
        Error::DimensionsOutsideRole { .. }
    ));
}

#[test]
fn an_original_above_the_role_maximum_is_refused_per_side() {
    let cases = [
        (ReceivedRole::AvatarOriginal, 1025, 1024),
        (ReceivedRole::AvatarOriginal, 1024, 1025),
        (ReceivedRole::BannerOriginal, 1801, 600),
        (ReceivedRole::BannerOriginal, 1800, 601),
        (ReceivedRole::LinkPreview, 321, 320),
        (ReceivedRole::LinkPreview, 320, 321),
    ];
    for (role, width, height) in cases {
        assert!(
            matches!(
                refusal(&simple_lossy(width, height, 100), role),
                Error::DimensionsOutsideRole { .. }
            ),
            "{role:?} {width}x{height}"
        );
    }
}

#[test]
fn the_largest_vp8_size_is_refused_by_every_role() {
    let file = simple_lossy(16_383, 16_383, 100);
    for role in [
        ReceivedRole::AvatarThumbnail,
        ReceivedRole::BannerThumbnail,
        ReceivedRole::AvatarOriginal,
        ReceivedRole::BannerOriginal,
        ReceivedRole::LinkPreview,
    ] {
        assert_eq!(
            refusal(&file, role),
            Error::DimensionsOutsideRole {
                width: 16_383,
                height: 16_383
            },
            "{role:?}"
        );
    }
}

#[test]
fn the_byte_cap_is_checked_before_the_container() {
    // 12 289 zero bytes are not RIFF, but the cap is the first step.
    let input = vec![0u8; 12_289];
    assert_eq!(
        refusal(&input, ReceivedRole::AvatarThumbnail),
        Error::TooManyBytes {
            length: 12_289,
            maximum: 12_288
        }
    );
}

#[test]
fn the_limits_of_each_role_are_the_ones_of_adr_0017_section_2_4() {
    let bytes = |role: ReceivedRole| -> usize { role.limits().maximum_file_bytes() };
    let decoded = |role: ReceivedRole| -> usize { role.limits().maximum_decoded_bytes() };
    assert_eq!(bytes(ReceivedRole::AvatarThumbnail), 12_288);
    assert_eq!(bytes(ReceivedRole::BannerThumbnail), 24_576);
    assert_eq!(bytes(ReceivedRole::AvatarOriginal), 1 << 20);
    assert_eq!(bytes(ReceivedRole::BannerOriginal), 2 << 20);
    assert_eq!(bytes(ReceivedRole::LinkPreview), 12 * 1024);
    assert_eq!(decoded(ReceivedRole::AvatarThumbnail), 192 * 192 * 3);
    assert_eq!(decoded(ReceivedRole::BannerThumbnail), 768 * 256 * 3);
    assert_eq!(decoded(ReceivedRole::AvatarOriginal), 1024 * 1024 * 3);
    assert_eq!(decoded(ReceivedRole::BannerOriginal), 1800 * 600 * 3);
    assert_eq!(decoded(ReceivedRole::LinkPreview), 320 * 320 * 3);
}
