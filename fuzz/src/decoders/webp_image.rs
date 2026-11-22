// SPDX-License-Identifier: AGPL-3.0-only
//! Family F8, pictures another user sends (ADR 0017): the validator of a received simple lossy WebP
//! for each role, and the decoder it alone feeds (`pigeon-image`).
//!
//! A picture has no product encoder, so the container is the canonical form checked: the bytes of
//! an accepted picture are exactly the one RIFF container of its `VP8 ` payload (header, sizes, one
//! chunk, the zero pad byte of an odd chunk, nothing else). The decoder must give a picture of the
//! validated size, or refuse.

use pigeon_image::webp::{DimensionRule, ReceivedRole, decode_rgb, validate_received};

use super::{
    Verdict, breach, check_agreement, disagreement, over_cap_seed, pick, same_bytes, seed,
};

/// The roles, in selector order.
const ROLES: [ReceivedRole; 5] = [
    ReceivedRole::AvatarThumbnail,
    ReceivedRole::BannerThumbnail,
    ReceivedRole::AvatarOriginal,
    ReceivedRole::BannerOriginal,
    ReceivedRole::LinkPreview,
];

/// The decoders, in selector order: the validator and the decoder, per role.
pub const DECODERS: [&str; 5] = [
    "webp::validate_received + decode_rgb (AvatarThumbnail)",
    "webp::validate_received + decode_rgb (BannerThumbnail)",
    "webp::validate_received + decode_rgb (AvatarOriginal)",
    "webp::validate_received + decode_rgb (BannerOriginal)",
    "webp::validate_received + decode_rgb (LinkPreview)",
];

/// The RIFF header, the chunk header, and where the `VP8 ` payload starts.
const PAYLOAD_OFFSET: usize = 20;
/// Bytes per pixel of the decoded picture.
const RGB_BYTES: usize = 3;

/// Runs the validator of the role byte 0 picks, then the decoder; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let limits = ROLES[index].limits();
    let Ok(validated) = validate_received(input, &limits) else {
        return Some(Verdict {
            decoder,
            accepted: false,
        });
    };
    same_bytes(decoder, &container_of(decoder, input), input);
    let (width, height) = (validated.width(), validated.height());
    let allowed = match limits.dimensions() {
        DimensionRule::Exactly {
            width: w,
            height: h,
        } => width == w && height == h,
        DimensionRule::AtMost {
            width: w,
            height: h,
        } => width <= w && height <= h,
    };
    let size = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(RGB_BYTES));
    check_agreement(
        decoder,
        allowed
            && size == Some(validated.decoded_bytes())
            && validated.decoded_bytes() <= limits.maximum_decoded_bytes(),
        "a validated picture is outside the limits of its role",
    );
    if let Ok(image) = decode_rgb(&validated)
        && (image.width() != width
            || image.height() != height
            || image.pixels().len() != validated.decoded_bytes())
    {
        disagreement(decoder, "the decoded picture is not the validated size");
    }
    Some(Verdict {
        decoder,
        accepted: true,
    })
}

/// The one container of the `VP8 ` payload that `input` names.
fn container_of(decoder: &'static str, input: &[u8]) -> Vec<u8> {
    let Some(size) = input.get(16..PAYLOAD_OFFSET) else {
        breach(
            "C1",
            decoder,
            "a validated picture is shorter than its headers",
        );
    };
    let length = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
    let Some(payload) = input.get(PAYLOAD_OFFSET..PAYLOAD_OFFSET + length) else {
        breach("C1", decoder, "a validated chunk runs past the picture");
    };
    let padded = length + length % 2;
    let Ok(riff_size) = u32::try_from(4 + 8 + padded) else {
        breach(
            "C1",
            decoder,
            "a validated picture does not fit a RIFF size",
        );
    };
    let mut container = b"RIFF".to_vec();
    container.extend_from_slice(&riff_size.to_le_bytes());
    container.extend_from_slice(b"WEBPVP8 ");
    container.extend_from_slice(size);
    container.extend_from_slice(payload);
    if length % 2 == 1 {
        container.push(0);
    }
    container
}

/// A container around a VP8 key frame header claiming `width` x `height` (the frame tag of a key
/// frame, the start code, the dimensions), with `extra` bytes of frame data after it.
fn picture(width: u16, height: u16, extra: usize) -> Vec<u8> {
    let mut payload = vec![0x10, 0, 0, 0x9d, 0x01, 0x2a];
    payload.extend_from_slice(&width.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend(std::iter::repeat_n(0, extra));
    let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut file = b"RIFF".to_vec();
    let padded = payload.len() + payload.len() % 2;
    file.extend_from_slice(&u32::try_from(12 + padded).unwrap_or(u32::MAX).to_le_bytes());
    file.extend_from_slice(b"WEBPVP8 ");
    file.extend_from_slice(&length.to_le_bytes());
    file.extend_from_slice(&payload);
    if payload.len() % 2 == 1 {
        file.push(0);
    }
    file
}

/// The seeds: a picture of an allowed size for each role, one with an odd chunk.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    vec![
        seed(0, &picture(192, 192, 64)),
        seed(1, &picture(768, 256, 64)),
        seed(2, &picture(64, 48, 65)),
        seed(3, &picture(1800, 600, 64)),
        seed(4, &picture(320, 200, 33)),
        // The largest file cap under 1 MiB of the roles (the originals take 1 and 2 MiB).
        over_cap_seed(
            1,
            ReceivedRole::BannerThumbnail.limits().maximum_file_bytes(),
        ),
    ]
}
