// SPDX-License-Identifier: AGPL-3.0-only
//! Padding of the plaintext, inside the end-to-end encryption.
//!
//! Spec sections 4.5 and 4.8: a node learns only the padded size of a blob,
//! never the length of a message. The padding therefore happens on the
//! plaintext, before `Session::encrypt`, and is removed after `decrypt`: the
//! length header and the zero run are ciphertext on the node. The stored blob
//! is the envelope header plus the ciphertext, so its length depends only on
//! the bucket of the message and on the message type (a session-starting
//! message carries the key agreement material and is longer than a ratchet
//! message), never on the message length.
//!
//! The padded plaintext sizes in [`PADDED_PLAINTEXT_BYTES`] are the stored
//! bucket sizes of spec section 4.5 (4, 16, 64 and 256 KiB) minus a headroom
//! for the envelope header and the ciphertext overhead, so a session-starting
//! message of a bucket still fits that bucket (the tests in
//! `tests/it/first_message_records.rs` measure it, with the 67-byte envelope
//! header). The largest one equals `MAX_PLAINTEXT_BYTES` of `pigeon-crypto`.
//!
//! Two layouts, told apart by their first byte, the padding version (ADR 0011
//! section 2.6; ADR 0012 section 2.2):
//!
//! - **Version 1, session-starting** ([`pad_session_start`],
//!   [`unpad_session_start`]): the version byte, the payload length as a
//!   4-byte big-endian integer, the payload (the first-message frame), then
//!   zero bytes up to the padded size, never below the 16 KiB bucket. The frame
//!   opens with a binding signed again for every message, so its first cipher
//!   block is already fresh.
//! - **Version 2, plain ratchet** ([`pad_ratchet`], [`unpad_ratchet`]): the
//!   version byte, the 4-byte big-endian length at the same place, then
//!   [`PADDING_FRESH_BYTES`] fresh bytes from `pigeon-crypto` (ADR 0013 row
//!   31), then the payload at offset [`RATCHET_HEADER_BYTES`] and zero bytes up
//!   to the smallest padded size. The libsignal message cipher is AES-256-CBC
//!   with the IV taken from the message key, so a profile put back to an older
//!   copy encrypts again under a used key and IV (ADR 0002 section 2.10, risk
//!   R7): the fresh bytes fill the first 16-byte block, so its cipher block
//!   differs between two such sends, and CBC chaining makes every later block
//!   differ.
//!
//! Each reader accepts exactly its own version and insists on the canonical
//! form (a known size, its version, a length that fits, zero padding, and the
//! smallest padded size that holds the payload above the floor of the message
//! kind), so one payload has one padded encoding up to the fresh bytes. The
//! fresh bytes are never read or checked: any value is accepted. That freedom
//! is safe only because nothing hashes, signs, identifies or deduplicates a
//! padded plaintext (the libsignal MAC covers the ciphertext, which is meant
//! to differ). Any later hash, signature, identifier or deduplication takes the
//! unpadded payload, never the padded plaintext (ADR 0011 section 2.6).

use pigeon_crypto::random::padding_fresh::{PADDING_FRESH_BYTES, padding_fresh_bytes};
use pigeon_crypto::session::MAX_PLAINTEXT_BYTES;

/// The stored blob sizes of spec section 4.5, smallest first. Documentation of
/// the target; the stored blob is a little shorter than its bucket (see the
/// module documentation).
pub const BUCKET_BYTES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];

/// The padded plaintext sizes, one per bucket of [`BUCKET_BYTES`]: 1, 13 and
/// 61 KiB leave 3 KiB for the 67-byte envelope header and the ciphertext
/// overhead of a session-starting message (about 2.4 KiB, mostly the
/// ML-KEM-1024 ciphertext);
/// the last is the largest plaintext `pigeon-crypto` accepts.
pub const PADDED_PLAINTEXT_BYTES: [usize; 4] = [1024, 13 * 1024, 61 * 1024, MAX_PLAINTEXT_BYTES];

/// The smallest padded plaintext a session-starting message may use: the one of
/// the 16 KiB bucket (ADR 0011 section 2.6, user decision of 2026-10-24 on
/// Q2 in ADR 0011: a frame goes in the smallest bucket that holds it, never below
/// 16 KiB). A frame with real records is larger than the 1 KiB size by itself;
/// the floor makes the rule hold by construction, not by that coincidence.
pub const SESSION_START_PADDED_BYTES: usize = PADDED_PLAINTEXT_BYTES[1];

/// Padding version 1: the layout of a session-starting plaintext.
const PADDING_VERSION_SESSION_START: u8 = 1;

/// Padding version 2: the layout of a plain ratchet plaintext, with fresh
/// bytes in its first block.
const PADDING_VERSION_RATCHET: u8 = 2;

/// The offset of the 4-byte big-endian payload length, after the version byte,
/// in both layouts.
const LENGTH_OFFSET: usize = 1;

/// Bytes before the payload of a session-starting plaintext: the version and
/// the 4-byte length.
pub const SESSION_START_HEADER_BYTES: usize = LENGTH_OFFSET + 4;

/// Bytes before the payload of a plain ratchet plaintext: the version, the
/// 4-byte length and the fresh bytes, exactly one AES block.
pub const RATCHET_HEADER_BYTES: usize = SESSION_START_HEADER_BYTES + PADDING_FRESH_BYTES;

/// The block length of AES, the cipher of the libsignal message body
/// (AES-256-CBC): the fresh bytes must complete the first block.
const AES_BLOCK_BYTES: usize = 16;

const _: () = assert!(RATCHET_HEADER_BYTES == AES_BLOCK_BYTES);

/// The largest padded plaintext size.
const LARGEST_PADDED_BYTES: usize = PADDED_PLAINTEXT_BYTES[PADDED_PLAINTEXT_BYTES.len() - 1];

/// The largest payload of a session-starting plaintext: the largest frame.
pub const MAX_SESSION_START_PAYLOAD_BYTES: usize =
    LARGEST_PADDED_BYTES - SESSION_START_HEADER_BYTES;

/// The largest payload of a plain ratchet plaintext, [`PADDING_FRESH_BYTES`]
/// below [`MAX_SESSION_START_PAYLOAD_BYTES`].
pub const MAX_RATCHET_PAYLOAD_BYTES: usize = LARGEST_PADDED_BYTES - RATCHET_HEADER_BYTES;

/// Why a payload could not be padded or a plaintext could not be unpadded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PaddingError {
    /// The payload does not fit the largest padded size.
    #[error("the payload does not fit the largest padded size")]
    PayloadTooLarge,
    /// The plaintext is not exactly one of the padded sizes.
    #[error("the plaintext is not one of the padded sizes")]
    NotAPaddedSize,
    /// The version byte is not the one of the reader's layout.
    #[error("the plaintext has an unknown padding version")]
    UnknownVersion,
    /// The declared payload length does not fit the plaintext.
    #[error("the declared payload length does not fit the plaintext")]
    LengthOutOfRange,
    /// The bytes after the payload are not all zero.
    #[error("the padding bytes are not all zero")]
    NonZeroPadding,
    /// The padded size is larger than the smallest one that holds the payload
    /// (above the floor of the message kind), so the payload would have two
    /// encodings.
    #[error("the plaintext is not in the smallest padded size that holds its payload")]
    NonMinimalSize,
    /// A session-starting plaintext is smaller than the 16 KiB bucket allows.
    #[error("a session-starting plaintext is below the 16 KiB bucket")]
    BelowSessionStartBucket,
}

/// One of the two padding layouts: its version byte, the bytes before its
/// payload and the smallest padded size it may use.
struct Layout {
    version: u8,
    header_bytes: usize,
    floor: usize,
}

/// Version 2, plain ratchet: fresh bytes after the length, no floor.
const RATCHET: Layout = Layout {
    version: PADDING_VERSION_RATCHET,
    header_bytes: RATCHET_HEADER_BYTES,
    floor: 0,
};

/// Version 2, plain ratchet, read from or written to an intro queue: the same
/// layout, never below the 16 KiB bucket, so the custodian cannot tell a
/// fallback message from a stranger's first message by its size (spec section
/// 4.5.8, "Padding of intro blobs").
const RATCHET_INTRO: Layout = Layout {
    version: PADDING_VERSION_RATCHET,
    header_bytes: RATCHET_HEADER_BYTES,
    floor: SESSION_START_PADDED_BYTES,
};

/// Version 1, session-starting: no fresh bytes, never below 16 KiB.
const SESSION_START: Layout = Layout {
    version: PADDING_VERSION_SESSION_START,
    header_bytes: SESSION_START_HEADER_BYTES,
    floor: SESSION_START_PADDED_BYTES,
};

/// The header of a plain ratchet padded plaintext of `payload_length` payload
/// bytes: padding version 2, the length, and fresh bytes drawn now. The one
/// writer of that header: every plain ratchet plaintext, including one built
/// inside a `SecretPayload`, starts with it.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_RATCHET_PAYLOAD_BYTES`].
pub fn ratchet_header(payload_length: usize) -> Result<[u8; RATCHET_HEADER_BYTES], PaddingError> {
    ratchet_padded_size(payload_length)?;
    let length = u32::try_from(payload_length).map_err(|_| PaddingError::PayloadTooLarge)?;
    let mut header = [0_u8; RATCHET_HEADER_BYTES];
    header[0] = PADDING_VERSION_RATCHET;
    header[LENGTH_OFFSET..SESSION_START_HEADER_BYTES].copy_from_slice(&length.to_be_bytes());
    header[SESSION_START_HEADER_BYTES..].copy_from_slice(padding_fresh_bytes().as_bytes());
    Ok(header)
}

/// The padded size of a plain ratchet plaintext of `payload_length` payload
/// bytes: the smallest size that holds [`RATCHET_HEADER_BYTES`] and the
/// payload.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_RATCHET_PAYLOAD_BYTES`].
pub fn ratchet_padded_size(payload_length: usize) -> Result<usize, PaddingError> {
    padded_size(&RATCHET, payload_length)
}

/// The padded size of a plain ratchet plaintext of `payload_length` payload
/// bytes for an intro queue: [`ratchet_padded_size`], and at least
/// [`SESSION_START_PADDED_BYTES`].
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_RATCHET_PAYLOAD_BYTES`].
pub fn ratchet_intro_padded_size(payload_length: usize) -> Result<usize, PaddingError> {
    padded_size(&RATCHET_INTRO, payload_length)
}

/// Pads the payload of a plain ratchet message (padding version 2) to the
/// smallest padded size that holds it. The result is a plaintext secret: the
/// caller wraps it in `Zeroizing`.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_RATCHET_PAYLOAD_BYTES`].
pub fn pad_ratchet(payload: &[u8]) -> Result<Vec<u8>, PaddingError> {
    let size = ratchet_padded_size(payload.len())?;
    let header = ratchet_header(payload.len())?;
    let mut padded = Vec::with_capacity(size);
    padded.extend_from_slice(&header);
    padded.extend_from_slice(payload);
    padded.resize(size, 0);
    Ok(padded)
}

/// The header of a session-starting padded plaintext whose frame has
/// `frame_length` bytes: padding version 1 and the length. The one writer of
/// that header: every session-starting plaintext, including one built inside a
/// `SecretPayload`, starts with it.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_SESSION_START_PAYLOAD_BYTES`].
pub fn session_start_header(
    frame_length: usize,
) -> Result<[u8; SESSION_START_HEADER_BYTES], PaddingError> {
    session_start_padded_size(frame_length)?;
    let length = u32::try_from(frame_length).map_err(|_| PaddingError::PayloadTooLarge)?;
    let mut header = [0_u8; SESSION_START_HEADER_BYTES];
    header[0] = PADDING_VERSION_SESSION_START;
    header[LENGTH_OFFSET..].copy_from_slice(&length.to_be_bytes());
    Ok(header)
}

/// The padded size of a session-starting plaintext whose frame has
/// `frame_length` bytes: the smallest size that holds the header and the frame
/// and is at least [`SESSION_START_PADDED_BYTES`].
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_SESSION_START_PAYLOAD_BYTES`].
pub fn session_start_padded_size(frame_length: usize) -> Result<usize, PaddingError> {
    padded_size(&SESSION_START, frame_length)
}

/// Pads the frame of a session-starting message (padding version 1) to the
/// smallest padded size that holds it and is at least
/// [`SESSION_START_PADDED_BYTES`]. The result is a plaintext secret: the caller
/// wraps it in `Zeroizing`.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_SESSION_START_PAYLOAD_BYTES`].
pub fn pad_session_start(frame: &[u8]) -> Result<Vec<u8>, PaddingError> {
    let size = session_start_padded_size(frame.len())?;
    let header = session_start_header(frame.len())?;
    let mut padded = Vec::with_capacity(size);
    padded.extend_from_slice(&header);
    padded.extend_from_slice(frame);
    padded.resize(size, 0);
    Ok(padded)
}

/// The smallest padded size of `layout` that holds `payload_length` bytes.
fn padded_size(layout: &Layout, payload_length: usize) -> Result<usize, PaddingError> {
    let needed = payload_length
        .checked_add(layout.header_bytes)
        .ok_or(PaddingError::PayloadTooLarge)?;
    smallest_size(needed, layout.floor).ok_or(PaddingError::PayloadTooLarge)
}

/// Returns the payload of a plain ratchet padded plaintext (padding version 2).
/// The fresh bytes are not read: any value is accepted.
///
/// # Errors
/// A [`PaddingError`] unless the plaintext is in the canonical form of version
/// 2 described in the module documentation; [`PaddingError::UnknownVersion`]
/// for a session-starting plaintext (version 1).
pub fn unpad_ratchet(padded: &[u8]) -> Result<&[u8], PaddingError> {
    unpad_layout(padded, &RATCHET)
}

/// Returns the payload of a plain ratchet padded plaintext that came through an
/// intro queue: the form of [`unpad_ratchet`] with the 16 KiB floor of
/// [`ratchet_intro_padded_size`].
///
/// # Errors
/// As [`unpad_ratchet`]; [`PaddingError::NonMinimalSize`] for a smaller size
/// than the floor.
pub fn unpad_ratchet_intro(padded: &[u8]) -> Result<&[u8], PaddingError> {
    unpad_layout(padded, &RATCHET_INTRO)
}

/// Returns the frame of a session-starting padded plaintext (padding version
/// 1): it must be at least [`SESSION_START_PADDED_BYTES`] long, the rule
/// [`pad_session_start`] writes by.
///
/// # Errors
/// [`PaddingError::BelowSessionStartBucket`] for a smaller padded size;
/// [`PaddingError::UnknownVersion`] for a plain ratchet plaintext (version 2);
/// the other errors of the canonical form, with the smallest size taken above
/// that floor.
pub fn unpad_session_start(padded: &[u8]) -> Result<&[u8], PaddingError> {
    if PADDED_PLAINTEXT_BYTES.contains(&padded.len()) && padded.len() < SESSION_START_PADDED_BYTES {
        return Err(PaddingError::BelowSessionStartBucket);
    }
    unpad_layout(padded, &SESSION_START)
}

/// The payload of `padded` in the canonical form of `layout`: the size is
/// checked before any byte is read, then the version, the length, the zero
/// tail and the smallest size. The bytes between the length and the payload
/// (the fresh bytes of version 2) are not read.
fn unpad_layout<'a>(padded: &'a [u8], layout: &Layout) -> Result<&'a [u8], PaddingError> {
    if !PADDED_PLAINTEXT_BYTES.contains(&padded.len()) {
        return Err(PaddingError::NotAPaddedSize);
    }
    let (header, rest) = padded
        .split_at_checked(layout.header_bytes)
        .ok_or(PaddingError::NotAPaddedSize)?;
    if header[0] != layout.version {
        return Err(PaddingError::UnknownVersion);
    }
    let declared = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = usize::try_from(declared).map_err(|_| PaddingError::LengthOutOfRange)?;
    let (payload, padding) = rest
        .split_at_checked(length)
        .ok_or(PaddingError::LengthOutOfRange)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(PaddingError::NonZeroPadding);
    }
    // One payload, one encoding: the writer picks the smallest size, so a
    // larger one is a second encoding of the same payload.
    if smallest_size(layout.header_bytes + length, layout.floor) != Some(padded.len()) {
        return Err(PaddingError::NonMinimalSize);
    }
    Ok(payload)
}

/// The smallest padded size of at least `needed` bytes and at least `floor`.
fn smallest_size(needed: usize, floor: usize) -> Option<usize> {
    PADDED_PLAINTEXT_BYTES
        .iter()
        .copied()
        .find(|size| *size >= needed && *size >= floor)
}

#[cfg(test)]
mod tests;
