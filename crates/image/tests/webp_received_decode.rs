// SPDX-License-Identifier: AGPL-3.0-only
//! Decoding of validated buffers with `image-webp` (card PS-337; ADR 0017
//! section 2.4, step 4). The decoder is reachable only through a
//! `ValidatedWebp`, which these tests build with the validator.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test code, as in `crypto`

mod support;

use pigeon_image::webp::{DecodeError, ReceivedRole, decode_rgb, validate_received};
use support::{REAL_LOSSY_1X1, simple_lossy};

#[test]
fn a_real_lossy_file_decodes_to_rgb8_of_the_validated_size() {
    let limits = ReceivedRole::AvatarOriginal.limits();
    let validated =
        validate_received(&REAL_LOSSY_1X1, &limits).expect("the sample is simple lossy");
    let image = decode_rgb(&validated).expect("the sample decodes");
    assert_eq!((image.width(), image.height()), (1, 1));
    assert_eq!(image.pixels().len(), validated.decoded_bytes());
    assert_eq!(image.pixels().len(), 3);
}

#[test]
fn a_valid_header_over_filler_bytes_is_refused_by_the_decoder_not_the_validator() {
    // The container and the header are fine, so the validator accepts it; the
    // entropy-coded data is not a picture, so the decoder says so with a typed
    // error and does not panic.
    let file = simple_lossy(192, 192, 200);
    let limits = ReceivedRole::AvatarThumbnail.limits();
    let validated = validate_received(&file, &limits).expect("header and container are valid");
    assert_eq!(decode_rgb(&validated), Err(DecodeError::Corrupt));
}
