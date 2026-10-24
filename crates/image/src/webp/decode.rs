// SPDX-License-Identifier: AGPL-3.0-only
//! Decoding of a validated buffer into RGB8 with `image-webp` (ADR 0017 section
//! 2.4, step 4).
//!
//! [`decode_rgb`] accepts a [`ValidatedWebp`] only, so the strict container
//! check and the IC2 size check have run before this module builds a decoder.
//! The pixel buffer is allocated at the size the validator bounded, and the
//! library's own memory limit is set as a second line. One transient
//! allocation is outside both: `image-webp`'s `init_partitions` allocates each
//! extra partition from a 24-bit size field (up to 16 MiB, zeroed, freed when
//! `read_exact` hits EOF) before reading it; it is bounded but not covered by
//! IC2 or `set_memory_limit`.

use std::io::Cursor;

use image_webp::WebPDecoder;

use super::error::DecodeError;
use super::validate::ValidatedWebp;

/// A decoded picture: RGB8, three bytes per pixel, rows from the top, no alpha
/// (IC8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbImage {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl RgbImage {
    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The pixels: `width x height x 3` bytes, red then green then blue.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }
}

/// Decodes a validated simple lossy WebP into RGB8.
///
/// # Errors
///
/// [`DecodeError::HeaderMismatch`] when the library reads a different size, an
/// alpha channel, an animation or a lossless picture than the validator did;
/// [`DecodeError::OutOfMemory`] when the pixel buffer cannot be reserved;
/// [`DecodeError::Corrupt`] when the bitstream itself is refused.
pub fn decode_rgb(validated: &ValidatedWebp<'_>) -> Result<RgbImage, DecodeError> {
    let mut decoder =
        WebPDecoder::new(Cursor::new(validated.bytes())).map_err(|_| DecodeError::Corrupt)?;
    decoder.set_memory_limit(validated.decoded_bytes());
    let agrees = decoder.dimensions() == (validated.width(), validated.height())
        && !decoder.has_alpha()
        && !decoder.is_animated()
        && decoder.is_lossy()
        && decoder.output_buffer_size() == Some(validated.decoded_bytes());
    if !agrees {
        return Err(DecodeError::HeaderMismatch);
    }
    let mut pixels = Vec::new();
    pixels
        .try_reserve_exact(validated.decoded_bytes())
        .map_err(|_| DecodeError::OutOfMemory)?;
    pixels.resize(validated.decoded_bytes(), 0);
    decoder
        .read_image(&mut pixels)
        .map_err(|_| DecodeError::Corrupt)?;
    Ok(RgbImage {
        width: validated.width(),
        height: validated.height(),
        pixels,
    })
}
