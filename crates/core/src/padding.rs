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
//! message of a bucket still fits that bucket (a test in `tests/it/roundtrip.rs`
//! measures it). The largest one equals `MAX_PLAINTEXT_BYTES` of `pigeon-crypto`.
//!
//! Layout of a padded plaintext: one version byte, the payload length as a
//! 4-byte big-endian integer, the payload, then zero bytes up to the padded
//! size. The reader insists on the canonical form (a known size, a known
//! version, a length that fits, zero padding, and the smallest padded size that
//! holds the payload above the floor of the message kind), so one payload has
//! exactly one padded encoding.

use pigeon_crypto::session::MAX_PLAINTEXT_BYTES;

/// The stored blob sizes of spec section 4.5, smallest first. Documentation of
/// the target; the stored blob is a little shorter than its bucket (see the
/// module documentation).
pub const BUCKET_BYTES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];

/// The padded plaintext sizes, one per bucket of [`BUCKET_BYTES`]: 1, 13 and
/// 61 KiB leave 3 KiB for the envelope header and the ciphertext of a
/// session-starting message (about 2.4 KiB, mostly the Kyber1024 ciphertext);
/// the last is the largest plaintext `pigeon-crypto` accepts.
pub const PADDED_PLAINTEXT_BYTES: [usize; 4] = [1024, 13 * 1024, 61 * 1024, MAX_PLAINTEXT_BYTES];

/// The smallest padded plaintext a session-starting message may use: the one of
/// the 16 KiB bucket (ADR 0011 section 2.6, user decision of 2026-10-24 on
/// PS-477 Q2: a frame goes in the smallest bucket that holds it, never below
/// 16 KiB). A frame with real records is larger than the 1 KiB size by itself;
/// the floor makes the rule hold by construction, not by that coincidence.
pub const SESSION_START_PADDED_BYTES: usize = PADDED_PLAINTEXT_BYTES[1];

/// Version of the padding layout; the first byte of every padded plaintext.
const PADDING_VERSION: u8 = 1;

/// Bytes before the payload: the version and the 4-byte length.
pub const HEADER_BYTES: usize = 5;

/// The largest payload that fits the largest padded size.
pub const MAX_PAYLOAD_BYTES: usize =
    PADDED_PLAINTEXT_BYTES[PADDED_PLAINTEXT_BYTES.len() - 1] - HEADER_BYTES;

/// Why a payload could not be padded or a plaintext could not be unpadded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PaddingError {
    /// The payload does not fit the largest padded size.
    #[error("the payload does not fit the largest padded size")]
    PayloadTooLarge,
    /// The plaintext is not exactly one of the padded sizes.
    #[error("the plaintext is not one of the padded sizes")]
    NotAPaddedSize,
    /// The version byte is unknown.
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

/// Pads `payload` to the smallest padded size that holds it. The result is a
/// plaintext secret: the caller wraps it in `Zeroizing`.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_PAYLOAD_BYTES`].
pub fn pad(payload: &[u8]) -> Result<Vec<u8>, PaddingError> {
    pad_to_at_least(payload, 0)
}

/// Pads the frame of a session-starting message to the smallest padded size
/// that holds it and is at least [`SESSION_START_PADDED_BYTES`]. The result is a
/// plaintext secret: the caller wraps it in `Zeroizing`.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_PAYLOAD_BYTES`].
pub fn pad_session_start(frame: &[u8]) -> Result<Vec<u8>, PaddingError> {
    pad_to_at_least(frame, SESSION_START_PADDED_BYTES)
}

/// The smallest padded size that holds `payload` and is at least `floor`.
fn pad_to_at_least(payload: &[u8], floor: usize) -> Result<Vec<u8>, PaddingError> {
    let needed = payload
        .len()
        .checked_add(HEADER_BYTES)
        .ok_or(PaddingError::PayloadTooLarge)?;
    let size = smallest_size(needed, floor).ok_or(PaddingError::PayloadTooLarge)?;
    let length = u32::try_from(payload.len()).map_err(|_| PaddingError::PayloadTooLarge)?;
    let mut padded = Vec::with_capacity(size);
    padded.push(PADDING_VERSION);
    padded.extend_from_slice(&length.to_be_bytes());
    padded.extend_from_slice(payload);
    padded.resize(size, 0);
    Ok(padded)
}

/// Returns the payload of a padded plaintext.
///
/// # Errors
/// A [`PaddingError`] unless the plaintext is in the canonical form described
/// in the module documentation.
pub fn unpad(padded: &[u8]) -> Result<&[u8], PaddingError> {
    unpad_above(padded, 0)
}

/// [`unpad`] for a plaintext whose size must be the smallest padded size that
/// holds the payload and is at least `floor` (what `pad_to_at_least` writes).
fn unpad_above(padded: &[u8], floor: usize) -> Result<&[u8], PaddingError> {
    if !PADDED_PLAINTEXT_BYTES.contains(&padded.len()) {
        return Err(PaddingError::NotAPaddedSize);
    }
    let (header, rest) = padded.split_at(HEADER_BYTES);
    if header[0] != PADDING_VERSION {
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
    if smallest_size(HEADER_BYTES + length, floor) != Some(padded.len()) {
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

/// As [`unpad`], for the plaintext of a session-starting message: it must be
/// at least [`SESSION_START_PADDED_BYTES`] long, the rule [`pad_session_start`]
/// writes by.
///
/// # Errors
/// [`PaddingError::BelowSessionStartBucket`] for a smaller padded size, and the
/// errors of [`unpad`], with the smallest size taken above that floor.
pub fn unpad_session_start(padded: &[u8]) -> Result<&[u8], PaddingError> {
    if PADDED_PLAINTEXT_BYTES.contains(&padded.len()) && padded.len() < SESSION_START_PADDED_BYTES {
        return Err(PaddingError::BelowSessionStartBucket);
    }
    unpad_above(padded, SESSION_START_PADDED_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_payload_gets_the_smallest_size() {
        let padded = pad(b"hello").unwrap();
        assert_eq!(padded.len(), PADDED_PLAINTEXT_BYTES[0]);
        assert_eq!(unpad(&padded).unwrap(), b"hello");
    }

    #[test]
    fn an_empty_payload_still_fills_a_size() {
        let padded = pad(&[]).unwrap();
        assert_eq!(padded.len(), PADDED_PLAINTEXT_BYTES[0]);
        assert_eq!(unpad(&padded).unwrap(), b"");
    }

    #[test]
    fn each_boundary_payload_picks_the_expected_size() {
        for (index, size) in PADDED_PLAINTEXT_BYTES.iter().enumerate() {
            let fits = vec![7_u8; size - HEADER_BYTES];
            let padded = pad(&fits).unwrap();
            assert_eq!(padded.len(), *size, "largest payload of size {index}");
            assert_eq!(unpad(&padded).unwrap(), fits.as_slice());
            if let Some(next) = PADDED_PLAINTEXT_BYTES.get(index + 1) {
                let one_more = vec![7_u8; size - HEADER_BYTES + 1];
                assert_eq!(pad(&one_more).unwrap().len(), *next, "one byte more");
            }
        }
    }

    #[test]
    fn a_payload_past_the_largest_size_is_refused() {
        let too_big = vec![0_u8; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(pad(&too_big), Err(PaddingError::PayloadTooLarge));
    }

    #[test]
    fn a_plaintext_of_another_size_is_refused() {
        let mut padded = pad(b"x").unwrap();
        padded.pop();
        assert_eq!(unpad(&padded), Err(PaddingError::NotAPaddedSize));
        assert_eq!(unpad(&[]), Err(PaddingError::NotAPaddedSize));
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut padded = pad(b"x").unwrap();
        padded[0] = 2;
        assert_eq!(unpad(&padded), Err(PaddingError::UnknownVersion));
    }

    #[test]
    fn a_length_past_the_padded_is_refused() {
        let mut padded = pad(b"x").unwrap();
        padded[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpad(&padded), Err(PaddingError::LengthOutOfRange));
    }

    #[test]
    fn a_session_start_never_pads_below_the_16_kib_bucket() {
        let padded = pad_session_start(b"short").unwrap();
        assert_eq!(padded.len(), SESSION_START_PADDED_BYTES);
        assert_eq!(unpad_session_start(&padded).unwrap(), b"short");
        // The control: the plain call picks the smallest size.
        assert_eq!(pad(b"short").unwrap().len(), PADDED_PLAINTEXT_BYTES[0]);
    }

    #[test]
    fn a_session_start_goes_in_the_smallest_bucket_that_holds_it_above_the_floor() {
        for (index, size) in PADDED_PLAINTEXT_BYTES.iter().enumerate().skip(1) {
            let fits = vec![7_u8; size - HEADER_BYTES];
            assert_eq!(
                pad_session_start(&fits).unwrap().len(),
                *size,
                "edge {index}"
            );
            if let Some(next) = PADDED_PLAINTEXT_BYTES.get(index + 1) {
                let one_more = vec![7_u8; size - HEADER_BYTES + 1];
                assert_eq!(pad_session_start(&one_more).unwrap().len(), *next);
            }
        }
        let too_big = vec![0_u8; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            pad_session_start(&too_big),
            Err(PaddingError::PayloadTooLarge)
        );
    }

    #[test]
    fn a_session_start_plaintext_in_the_smallest_size_is_refused() {
        let small = pad(b"short").unwrap();
        assert_eq!(small.len(), PADDED_PLAINTEXT_BYTES[0]);
        assert_eq!(
            unpad_session_start(&small),
            Err(PaddingError::BelowSessionStartBucket)
        );
        // Other malformed sizes keep their own error.
        assert_eq!(unpad_session_start(&[]), Err(PaddingError::NotAPaddedSize));
    }

    /// `payload` padded to `size`, a valid layout in a larger bucket than the
    /// writer would pick.
    fn padded_to(payload: &[u8], size: usize) -> Vec<u8> {
        let mut padded = vec![PADDING_VERSION];
        padded.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        padded.extend_from_slice(payload);
        padded.resize(size, 0);
        padded
    }

    #[test]
    fn a_bucket_larger_than_the_payload_needs_is_refused() {
        for larger in &PADDED_PLAINTEXT_BYTES[1..] {
            let padded = padded_to(b"short", *larger);
            assert_eq!(unpad(&padded), Err(PaddingError::NonMinimalSize));
        }
        // The control: the smallest size holds the same payload.
        assert_eq!(
            unpad(&padded_to(b"short", PADDED_PLAINTEXT_BYTES[0])).unwrap(),
            b"short"
        );
    }

    #[test]
    fn a_payload_one_byte_past_a_size_is_accepted_in_the_next_size_only() {
        let payload = vec![7_u8; PADDED_PLAINTEXT_BYTES[1] - HEADER_BYTES + 1];
        assert_eq!(unpad(&pad(&payload).unwrap()).unwrap(), payload.as_slice());
        let larger = padded_to(&payload, PADDED_PLAINTEXT_BYTES[3]);
        assert_eq!(unpad(&larger), Err(PaddingError::NonMinimalSize));
    }

    #[test]
    fn a_session_start_in_a_bucket_above_the_smallest_one_above_the_floor_is_refused() {
        let larger = padded_to(b"short", PADDED_PLAINTEXT_BYTES[2]);
        assert_eq!(
            unpad_session_start(&larger),
            Err(PaddingError::NonMinimalSize)
        );
        // The floor itself is the smallest size for a short frame.
        let at_floor = padded_to(b"short", SESSION_START_PADDED_BYTES);
        assert_eq!(unpad_session_start(&at_floor).unwrap(), b"short");
    }

    #[test]
    fn non_zero_padding_is_refused() {
        let mut padded = pad(b"x").unwrap();
        let last = padded.len() - 1;
        padded[last] = 1;
        assert_eq!(unpad(&padded), Err(PaddingError::NonZeroPadding));
    }
}
