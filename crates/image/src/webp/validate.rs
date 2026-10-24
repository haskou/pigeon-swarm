// SPDX-License-Identifier: AGPL-3.0-only
//! The validator of received simple lossy WebP: the whole of ADR 0017 section
//! 2.4, steps 1 to 3, with no decoder involved.

use super::container::simple_lossy_payload;
use super::error::ReceivedWebpError as Error;
use super::frame_header::parse_key_frame_header;
use super::limits::{RGB_BYTES_PER_PIXEL, ReceivedLimits};

/// Bytes that passed [`validate_received`]: a canonical simple lossy WebP of a
/// size the role allows. The only way to build one is the validator, and the
/// decoder takes nothing else (IC2, IC4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ValidatedWebp<'bytes> {
    bytes: &'bytes [u8],
    width: u32,
    height: u32,
    decoded_bytes: usize,
}

/// Prints the dimensions and the byte length only: the picture bytes are
/// content and stay out of logs and panic messages.
impl std::fmt::Debug for ValidatedWebp<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValidatedWebp")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_length", &self.bytes.len())
            .finish()
    }
}

impl<'bytes> ValidatedWebp<'bytes> {
    /// The validated file, byte for byte as it was received.
    #[must_use]
    pub const fn bytes(&self) -> &'bytes [u8] {
        self.bytes
    }

    /// Width in pixels, from the key frame header of the `VP8 ` chunk.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels, from the key frame header of the `VP8 ` chunk.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Size of the RGB8 buffer the decode needs: `width x height x 3`, already
    /// checked against the cap of the role.
    #[must_use]
    pub const fn decoded_bytes(&self) -> usize {
        self.decoded_bytes
    }
}

/// Checks that `input` is a simple lossy WebP and nothing else, within
/// `limits`, reading bytes only (ADR 0017 section 2.4, steps 1 to 3).
///
/// The order is fixed: byte cap, canonical RIFF container with exactly one
/// `VP8 ` chunk (IC4), VP8 key frame header, dimensions of the role and decoded
/// size (IC2). `VP8L`, `VP8X`, `ALPH`, animation, metadata chunks, trailing
/// bytes, size mismatches and non-canonical padding are all refused here.
///
/// # Errors
///
/// Returns the first [`Error`] found; it carries no picture content.
pub fn validate_received<'bytes>(
    input: &'bytes [u8],
    limits: &ReceivedLimits,
) -> Result<ValidatedWebp<'bytes>, Error> {
    if input.len() > limits.maximum_file_bytes() {
        return Err(Error::TooManyBytes {
            length: input.len(),
            maximum: limits.maximum_file_bytes(),
        });
    }
    let payload = simple_lossy_payload(input)?;
    let header = parse_key_frame_header(payload)?;
    if !limits.dimensions().allows(header.width, header.height) {
        return Err(Error::DimensionsOutsideRole {
            width: header.width,
            height: header.height,
        });
    }
    let decoded_bytes = decoded_size(header.width, header.height)
        .filter(|size| *size <= limits.maximum_decoded_bytes())
        .ok_or(Error::DecodedSizeTooLarge {
            width: header.width,
            height: header.height,
        })?;
    Ok(ValidatedWebp {
        bytes: input,
        width: header.width,
        height: header.height,
        decoded_bytes,
    })
}

/// `width x height x 3`, or `None` when it does not fit a `usize`.
fn decoded_size(width: u32, height: u32) -> Option<usize> {
    usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(RGB_BYTES_PER_PIXEL)
}

#[cfg(test)]
mod tests {
    use super::super::limits::{at_most, new_limits};
    use super::*;

    /// A well-formed file whose key frame header claims `width` x `height`.
    fn file_claiming(width: u16, height: u16) -> Vec<u8> {
        let mut payload = vec![0x10, 0, 0, 0x9d, 0x01, 0x2a];
        payload.extend_from_slice(&width.to_le_bytes());
        payload.extend_from_slice(&height.to_le_bytes());
        let mut file = b"RIFF".to_vec();
        file.extend_from_slice(&u32::try_from(4 + 8 + payload.len()).unwrap().to_le_bytes());
        file.extend_from_slice(b"WEBPVP8 ");
        file.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        file.extend_from_slice(&payload);
        file
    }

    #[test]
    fn a_decoded_size_above_the_cap_is_refused_even_when_the_sides_fit() {
        // No profile role can reach this branch (their caps equal the largest
        // allowed `width x height x 3`), so a role with a lowered cap is built.
        let lowered = new_limits(1 << 20, at_most(16_383, 16_383), 1_000);
        assert_eq!(
            validate_received(&file_claiming(16_383, 16_383), &lowered),
            Err(Error::DecodedSizeTooLarge {
                width: 16_383,
                height: 16_383
            })
        );
    }

    #[test]
    fn a_decoded_size_equal_to_the_cap_is_accepted() {
        let exact = new_limits(1 << 20, at_most(100, 100), 100 * 50 * 3);
        assert!(validate_received(&file_claiming(100, 50), &exact).is_ok());
    }
}
