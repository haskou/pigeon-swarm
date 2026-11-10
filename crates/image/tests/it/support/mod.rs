// SPDX-License-Identifier: AGPL-3.0-only
//! Builders of WebP byte strings for the integration tests of the received
//! path. Valid fixtures are generated from known bytes, never stored as files
//! (card PS-337), so there is no binary blob to license.
//!
//! Each module of the `it` binary uses a different part of this module.
#![allow(dead_code, clippy::unwrap_used)]

/// Offset of the RIFF size field.
pub const RIFF_SIZE_AT: usize = 4;
/// Offset of the first chunk tag.
pub const CHUNK_TAG_AT: usize = 12;
/// Offset of the first chunk size field.
pub const CHUNK_SIZE_AT: usize = 16;
/// Offset of the first chunk payload.
pub const PAYLOAD_AT: usize = 20;
/// Offset of the VP8 frame tag (three bytes) in a simple lossy file.
pub const FRAME_TAG_AT: usize = PAYLOAD_AT;
/// Offset of the VP8 start code in a simple lossy file.
pub const START_CODE_AT: usize = PAYLOAD_AT + 3;
/// Offset of the width field (14 bits and 2 scale bits) in a simple lossy file.
pub const WIDTH_AT: usize = PAYLOAD_AT + 6;
/// Offset of the height field (14 bits and 2 scale bits) in a simple lossy file.
pub const HEIGHT_AT: usize = PAYLOAD_AT + 8;

/// A real 1 x 1 lossy WebP of 42 bytes (a well-known smallest sample), so the
/// decode test runs `image-webp` on genuine VP8 data.
pub const REAL_LOSSY_1X1: [u8; 42] = [
    0x52, 0x49, 0x46, 0x46, 0x22, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
    0x16, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x01, 0x00, 0x01, 0x00, 0x0e, 0xc0,
    0xfe, 0x25, 0xa4, 0x00, 0x03, 0x70, 0x00, 0x00, 0x00, 0x00,
];

/// The payload of a `VP8 ` chunk: a key frame header claiming `width` x
/// `height` (shown, version 0, empty first partition), then `body_len` filler
/// bytes. It is a valid header and not a decodable picture.
pub fn key_frame_payload(width: u16, height: u16, body_len: usize) -> Vec<u8> {
    let mut payload = vec![0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a];
    payload.extend_from_slice(&width.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend(std::iter::repeat_n(7u8, body_len));
    payload
}

/// A RIFF/WEBP container holding `chunks` in order, each with its pad byte when
/// the size is odd, and a RIFF size field that matches the length.
pub fn riff_with_chunks(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    for (tag, payload) in chunks {
        body.extend_from_slice(*tag);
        body.extend_from_slice(&le32(payload.len()));
        body.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            body.push(0);
        }
    }
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&le32(body.len()));
    file.extend_from_slice(&body);
    file
}

/// The one accepted shape: RIFF, one `VP8 ` chunk of `key_frame_payload`.
pub fn simple_lossy(width: u16, height: u16, body_len: usize) -> Vec<u8> {
    riff_with_chunks(&[(b"VP8 ", &key_frame_payload(width, height, body_len))])
}

/// Writes `value` as a little-endian `u32` at `offset`.
pub fn set_u32(file: &mut [u8], offset: usize, value: u32) {
    file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes `value` as a little-endian `u16` at `offset`.
pub fn set_u16(file: &mut [u8], offset: usize, value: u16) {
    file[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Makes the RIFF size field equal the length minus 8 again after an edit.
pub fn fix_riff_size(file: &mut [u8]) {
    let size = u32::try_from(file.len() - 8).unwrap();
    set_u32(file, RIFF_SIZE_AT, size);
}

fn le32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}
