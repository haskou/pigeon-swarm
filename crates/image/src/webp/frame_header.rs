// SPDX-License-Identifier: AGPL-3.0-only
//! The VP8 key frame header (RFC 6386 section 9.1), read from the payload of
//! the `VP8 ` chunk before any decoder exists (ADR 0017 section 2.4, step 2).
//!
//! Layout of the first 10 bytes of a key frame:
//!
//! | Bytes | Content |
//! |---|---|
//! | 0..3 | frame tag, 24 bits little-endian: bit 0 frame type (0 is a key frame), bits 1 to 3 version, bit 4 `show_frame`, bits 5 to 23 first partition size |
//! | 3..6 | start code `9d 01 2a` |
//! | 6..8 | width in the low 14 bits, horizontal scale in the top 2 |
//! | 8..10 | height in the low 14 bits, vertical scale in the top 2 |

use super::error::ReceivedWebpError as Error;

/// Bytes of the key frame header that precede the first partition.
const KEY_FRAME_HEADER_LEN: usize = 10;
/// The start code of a key frame.
const START_CODE: [u8; 3] = [0x9d, 0x01, 0x2a];
/// Mask of the 14 bits of a width or a height.
const SIDE_MASK: u16 = 0x3fff;
/// Highest bitstream version defined by RFC 6386 section 9.1.
const HIGHEST_VERSION: u8 = 3;

/// The facts of a key frame header that the validator needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyFrameHeader {
    /// Width in pixels, 1 to 16 383.
    pub(super) width: u32,
    /// Height in pixels, 1 to 16 383.
    pub(super) height: u32,
}

/// Parses and checks the key frame header at the start of `payload`.
pub(super) fn parse_key_frame_header(payload: &[u8]) -> Result<KeyFrameHeader, Error> {
    let Some(header) = payload.get(..KEY_FRAME_HEADER_LEN) else {
        return Err(Error::FrameHeaderTooShort);
    };
    let tag = u32::from_le_bytes([header[0], header[1], header[2], 0]);
    if tag & 1 != 0 {
        return Err(Error::NotKeyFrame);
    }
    if u8::try_from((tag >> 1) & 0b111).unwrap_or(u8::MAX) > HIGHEST_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if (tag >> 4) & 1 == 0 {
        return Err(Error::FrameNotShown);
    }
    let first_partition_len = usize::try_from(tag >> 5).unwrap_or(usize::MAX);
    if header[3..6] != START_CODE {
        return Err(Error::BadStartCode);
    }
    if first_partition_len > payload.len() - KEY_FRAME_HEADER_LEN {
        return Err(Error::FirstPartitionOverrunsPayload);
    }
    let width = u16::from_le_bytes([header[6], header[7]]);
    let height = u16::from_le_bytes([header[8], header[9]]);
    if (width | height) & !SIDE_MASK != 0 {
        return Err(Error::ScaleBitsSet);
    }
    if width == 0 || height == 0 {
        return Err(Error::ZeroDimension);
    }
    Ok(KeyFrameHeader {
        width: u32::from(width),
        height: u32::from(height),
    })
}
