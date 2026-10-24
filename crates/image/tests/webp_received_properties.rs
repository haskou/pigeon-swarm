// SPDX-License-Identifier: AGPL-3.0-only
//! Property tests of the received-WebP validator over arbitrary and mutated
//! bytes (card PS-337, the stand-in for a fuzz target until a `cargo-fuzz`
//! setup exists; ADR 0017 section 4, "Fuzzing and corpus").
//!
//! Three properties: the validator never panics, a file that is invalid by
//! construction is never accepted, and a file it does accept is the canonical
//! encoding of its payload (one picture, one encoding) within the role.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test code, as in `crypto`

mod support;

use pigeon_image::webp::{ReceivedRole, validate_received};
use proptest::prelude::*;
use support::{
    CHUNK_TAG_AT, FRAME_TAG_AT, HEIGHT_AT, PAYLOAD_AT, RIFF_SIZE_AT, START_CODE_AT, WIDTH_AT,
    key_frame_payload, riff_with_chunks, set_u16, simple_lossy,
};

const ROLES: [ReceivedRole; 5] = [
    ReceivedRole::AvatarThumbnail,
    ReceivedRole::BannerThumbnail,
    ReceivedRole::AvatarOriginal,
    ReceivedRole::BannerOriginal,
    ReceivedRole::LinkPreview,
];

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        // A failing case is reported in the test output; nothing is written
        // into the repository (handbook, toolchain notes).
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// An independent statement of "canonical simple lossy WebP" that every
/// accepted input must satisfy. It does not call the code under test.
fn assert_canonical_within_role(input: &[u8], role: ReceivedRole, width: u32, height: u32) {
    let limits = role.limits();
    assert!(input.len() <= limits.maximum_file_bytes());
    let payload_len = u32::from_le_bytes(input[16..20].try_into().unwrap()) as usize;
    let payload = &input[PAYLOAD_AT..PAYLOAD_AT + payload_len];
    assert_eq!(
        input,
        riff_with_chunks(&[(b"VP8 ", payload)]).as_slice(),
        "an accepted file is the canonical encoding of its payload"
    );
    assert_eq!(payload[0] & 1, 0, "key frame");
    assert_eq!(payload[3..6], [0x9d, 0x01, 0x2a]);
    let header_width = u16::from_le_bytes([payload[6], payload[7]]);
    let header_height = u16::from_le_bytes([payload[8], payload[9]]);
    assert_eq!(
        (header_width >> 14, header_height >> 14),
        (0, 0),
        "scale bits"
    );
    assert_eq!(
        (u32::from(header_width), u32::from(header_height)),
        (width, height)
    );
    assert!(width >= 1 && height >= 1);
    assert!(usize::try_from(width * height * 3).unwrap() <= limits.maximum_decoded_bytes());
}

fn check_all_roles(input: &[u8]) {
    for role in ROLES {
        if let Ok(validated) = validate_received(input, &role.limits()) {
            assert_canonical_within_role(input, role, validated.width(), validated.height());
        }
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn arbitrary_bytes_never_panic_and_an_accepted_one_is_canonical(
        input in prop::collection::vec(any::<u8>(), 0..300)
    ) {
        check_all_roles(&input);
    }

    #[test]
    fn arbitrary_bytes_behind_a_valid_riff_header_never_panic(
        riff_size in any::<u32>(),
        tag in prop_oneof![Just(*b"VP8 "), Just(*b"VP8L"), Just(*b"VP8X"), any::<[u8; 4]>()],
        chunk_size in any::<u32>(),
        rest in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut input = b"RIFF".to_vec();
        input.extend_from_slice(&riff_size.to_le_bytes());
        input.extend_from_slice(b"WEBP");
        input.extend_from_slice(&tag);
        input.extend_from_slice(&chunk_size.to_le_bytes());
        input.extend_from_slice(&rest);
        check_all_roles(&input);
    }

    #[test]
    fn every_valid_fixture_of_the_original_role_is_accepted(
        width in 1u16..=1024,
        height in 1u16..=1024,
        body_len in 0usize..2000,
    ) {
        let file = simple_lossy(width, height, body_len);
        let limits = ReceivedRole::AvatarOriginal.limits();
        let validated = validate_received(&file, &limits).expect("a valid fixture is accepted");
        prop_assert_eq!((validated.width(), validated.height()), (u32::from(width), u32::from(height)));
    }

    #[test]
    fn every_valid_thumbnail_fixture_is_accepted_for_its_role_only(body_len in 0usize..2000) {
        let avatar = simple_lossy(192, 192, body_len);
        let banner = simple_lossy(768, 256, body_len);
        prop_assert!(validate_received(&avatar, &ReceivedRole::AvatarThumbnail.limits()).is_ok());
        prop_assert!(validate_received(&banner, &ReceivedRole::BannerThumbnail.limits()).is_ok());
        prop_assert!(validate_received(&avatar, &ReceivedRole::BannerThumbnail.limits()).is_err());
        prop_assert!(validate_received(&banner, &ReceivedRole::AvatarThumbnail.limits()).is_err());
    }

    #[test]
    fn random_byte_edits_of_a_valid_file_never_panic_and_stay_canonical_if_accepted(
        body_len in 0usize..64,
        edits in prop::collection::vec((0usize..100, any::<u8>()), 1..5),
    ) {
        let mut file = simple_lossy(192, 192, body_len);
        for (position, value) in edits {
            let index = position % file.len();
            file[index] = value;
        }
        check_all_roles(&file);
    }
}

/// A change that makes a valid file invalid whatever its size, with the reason.
#[derive(Debug, Clone)]
enum Corruption {
    Truncate(usize),
    Append(Vec<u8>),
    RiffSize(u32),
    FirstChunkTag([u8; 4]),
    RiffMagicByte(usize, u8),
    StartCodeByte(usize, u8),
    InterFrame,
    ScaleBits(bool, u16),
    ChunkSizeBeyondInput(u32),
    InsertBeforeFrame,
}

fn corruption() -> impl Strategy<Value = Corruption> {
    prop_oneof![
        (1usize..40).prop_map(Corruption::Truncate),
        prop::collection::vec(any::<u8>(), 1..16).prop_map(Corruption::Append),
        any::<u32>().prop_map(Corruption::RiffSize),
        any::<[u8; 4]>().prop_map(Corruption::FirstChunkTag),
        (0usize..4, 1u8..=255).prop_map(|(at, flip)| Corruption::RiffMagicByte(at, flip)),
        (0usize..3, 1u8..=255).prop_map(|(at, flip)| Corruption::StartCodeByte(at, flip)),
        Just(Corruption::InterFrame),
        (any::<bool>(), 1u16..=3).prop_map(|(wide, scale)| Corruption::ScaleBits(wide, scale)),
        (1u32..1000).prop_map(Corruption::ChunkSizeBeyondInput),
        Just(Corruption::InsertBeforeFrame),
    ]
}

/// Applies the corruption and says whether it can be a no-op for this file
/// (a random value equal to the correct one), in which case the case is skipped.
fn corrupt(file: &mut Vec<u8>, corruption: &Corruption) -> bool {
    match corruption {
        Corruption::Truncate(count) => file.truncate(file.len().saturating_sub(*count)),
        Corruption::Append(bytes) => file.extend_from_slice(bytes),
        Corruption::RiffSize(value) => {
            if *value as usize == file.len() - 8 {
                return false;
            }
            file[RIFF_SIZE_AT..RIFF_SIZE_AT + 4].copy_from_slice(&value.to_le_bytes());
        }
        Corruption::FirstChunkTag(tag) => {
            if tag == b"VP8 " {
                return false;
            }
            file[CHUNK_TAG_AT..CHUNK_TAG_AT + 4].copy_from_slice(tag);
        }
        Corruption::RiffMagicByte(at, flip) => file[*at] ^= flip,
        Corruption::StartCodeByte(at, flip) => file[START_CODE_AT + at] ^= flip,
        Corruption::InterFrame => file[FRAME_TAG_AT] |= 1,
        Corruption::ScaleBits(wide, scale) => {
            let (at, side) = if *wide {
                (WIDTH_AT, 192)
            } else {
                (HEIGHT_AT, 192)
            };
            set_u16(file, at, side | (scale << 14));
        }
        Corruption::ChunkSizeBeyondInput(extra) => {
            let beyond = u32::try_from(file.len() - PAYLOAD_AT).unwrap() + extra;
            file[16..20].copy_from_slice(&beyond.to_le_bytes());
        }
        Corruption::InsertBeforeFrame => {
            let extra = riff_with_chunks(&[(b"EXIF", &[1, 2])]);
            let mut inserted = file[..12].to_vec();
            inserted.extend_from_slice(&extra[12..]);
            inserted.extend_from_slice(&file[12..]);
            *file = inserted;
            let size = u32::try_from(file.len() - 8).unwrap();
            file[RIFF_SIZE_AT..RIFF_SIZE_AT + 4].copy_from_slice(&size.to_le_bytes());
        }
    }
    true
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_file_corrupted_in_a_known_invalid_way_is_never_accepted(
        body_len in 0usize..64,
        change in corruption(),
    ) {
        let mut file = simple_lossy(192, 192, body_len);
        prop_assume!(corrupt(&mut file, &change));
        for role in ROLES {
            prop_assert!(
                validate_received(&file, &role.limits()).is_err(),
                "{change:?} was accepted for {role:?}"
            );
        }
    }
}

#[test]
fn a_valid_payload_is_the_planted_good_control_of_the_corruption_test() {
    // Without this control the "never accepted" property could pass because
    // the base file was already invalid.
    let file = simple_lossy(192, 192, 10);
    assert!(validate_received(&file, &ReceivedRole::AvatarThumbnail.limits()).is_ok());
    assert_eq!(key_frame_payload(192, 192, 10).len(), 20);
}

#[test]
fn every_single_byte_change_in_the_headers_is_refused_or_still_canonical() {
    // 30 header bytes x 255 other values, for each role: exhaustive and cheap.
    let base = simple_lossy(192, 192, 11);
    for index in 0..30 {
        for value in 0..=255u8 {
            if value == base[index] {
                continue;
            }
            let mut file = base.clone();
            file[index] = value;
            check_all_roles(&file);
        }
    }
}
