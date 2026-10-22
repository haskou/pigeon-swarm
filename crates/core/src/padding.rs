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
//! message of a bucket still fits that bucket (a test in `tests/roundtrip.rs`
//! measures it). The largest one equals `MAX_PLAINTEXT_BYTES` of `pigeon-crypto`.
//!
//! Layout of a padded plaintext: one version byte, the payload length as a
//! 4-byte big-endian integer, the payload, then zero bytes up to the padded
//! size. The reader insists on the canonical form (a known size, a known
//! version, a length that fits, zero padding), so one payload has exactly one
//! padded encoding.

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
}

/// Pads `payload` to the smallest padded size that holds it. The result is a
/// plaintext secret: the caller wraps it in `Zeroizing`.
///
/// # Errors
/// [`PaddingError::PayloadTooLarge`] past [`MAX_PAYLOAD_BYTES`].
pub fn pad(payload: &[u8]) -> Result<Vec<u8>, PaddingError> {
    let needed = payload.len() + HEADER_BYTES;
    let size = PADDED_PLAINTEXT_BYTES
        .iter()
        .copied()
        .find(|size| *size >= needed)
        .ok_or(PaddingError::PayloadTooLarge)?;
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
    Ok(payload)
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
    fn non_zero_padding_is_refused() {
        let mut padded = pad(b"x").unwrap();
        let last = padded.len() - 1;
        padded[last] = 1;
        assert_eq!(unpad(&padded), Err(PaddingError::NonZeroPadding));
    }
}
