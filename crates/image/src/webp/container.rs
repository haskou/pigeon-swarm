// SPDX-License-Identifier: AGPL-3.0-only
//! The strict RIFF check of ADR 0017 IC4: the container of a simple lossy WebP
//! is `RIFF`, a size field, `WEBP`, one `VP8 ` chunk, a zero pad byte when the
//! chunk size is odd, and nothing else.
//!
//! Ported from the PS-303 harness parser (`riff.rs`), which was throwaway code.
//! The two changes: the pad byte error is split in "missing" and "not zero",
//! and the size arithmetic uses checked conversions so it is exact on 32-bit
//! targets such as `wasm32`.

use super::error::ReceivedWebpError as Error;

/// Bytes of the RIFF header (`RIFF`, size, `WEBP`).
const RIFF_HEADER_LEN: usize = 12;
/// Bytes of a chunk header (four-byte tag, four-byte little-endian size).
const CHUNK_HEADER_LEN: usize = 8;
/// Offset of the chunk payload in a simple lossy file.
const PAYLOAD_OFFSET: usize = RIFF_HEADER_LEN + CHUNK_HEADER_LEN;
/// The only chunk tag a received picture may hold.
const LOSSY_CHUNK_TAG: [u8; 4] = *b"VP8 ";

/// Checks the container and returns the payload of the one `VP8 ` chunk.
///
/// The returned slice is exactly the chunk payload: the pad byte, if any, is
/// verified and not included.
pub(super) fn simple_lossy_payload(input: &[u8]) -> Result<&[u8], Error> {
    let Some(header) = input.get(..PAYLOAD_OFFSET) else {
        return Err(Error::TooShort);
    };
    if header[0..4] != *b"RIFF" {
        return Err(Error::NotRiff);
    }
    if header[8..12] != *b"WEBP" {
        return Err(Error::NotWebp);
    }
    let declared = read_u32_le(&header[4..8]);
    if !riff_size_matches(declared, input.len()) {
        return Err(Error::RiffSizeMismatch {
            declared,
            length: input.len(),
        });
    }
    let tag = [header[12], header[13], header[14], header[15]];
    if tag != LOSSY_CHUNK_TAG {
        return Err(Error::WrongFirstChunk(tag));
    }
    let payload_len =
        usize::try_from(read_u32_le(&header[16..20])).map_err(|_| Error::ChunkOverrunsInput)?;
    let payload_end = PAYLOAD_OFFSET
        .checked_add(payload_len)
        .filter(|end| *end <= input.len())
        .ok_or(Error::ChunkOverrunsInput)?;
    let after_chunk = check_pad_byte(input, payload_end, payload_len)?;
    if after_chunk != input.len() {
        return Err(Error::TrailingBytes(input.len() - after_chunk));
    }
    Ok(&input[PAYLOAD_OFFSET..payload_end])
}

/// Verifies the pad byte of an odd-sized chunk and returns the offset after it.
fn check_pad_byte(input: &[u8], payload_end: usize, payload_len: usize) -> Result<usize, Error> {
    if payload_len.is_multiple_of(2) {
        return Ok(payload_end);
    }
    match input.get(payload_end) {
        None => Err(Error::MissingPadByte),
        Some(0) => Ok(payload_end + 1),
        Some(_) => Err(Error::NonZeroPadByte),
    }
}

/// Whether the RIFF size field equals the input length minus 8 (IC4).
fn riff_size_matches(declared: u32, input_len: usize) -> bool {
    usize::try_from(declared)
        .ok()
        .and_then(|size| size.checked_add(CHUNK_HEADER_LEN))
        .is_some_and(|total| total == input_len)
}

fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
