// SPDX-License-Identifier: AGPL-3.0-only
//! The chunk arithmetic of the history format (ADR 0019 sections 2.6 and 2.7):
//! sizes, the nonce of a chunk and the canonical chunk layout of a body.
//!
//! Pure functions over lengths: nothing here derives a key or touches a byte of
//! a plaintext, which is what lets the reader decide every length question
//! before any secret work (section 2.7 steps 7 and 8).

use super::error::HistoryError;

/// Plaintext bytes of every chunk but the last (ADR 0019 section 2.6). The size
/// is part of cipher id 1.
pub(super) const CHUNK_PLAINTEXT_LEN: usize = 65_536;
/// Length of the AES-GCM tag that ends every chunk.
pub(super) const TAG_LEN: usize = 16;
/// Stored length of a full chunk: ciphertext and tag (the `F` of section 2.7).
pub(super) const FULL_CHUNK_LEN: usize = CHUNK_PLAINTEXT_LEN + TAG_LEN;
/// Length of an AES-GCM nonce.
pub(super) const NONCE_LEN: usize = 12;
/// The format ceiling on a plaintext: `2^32 - 1` bytes, so at most 65 536 chunks
/// and a chunk index that fits a `u32` (ADR 0019 section 2.7).
pub(super) const FORMAT_CEILING: u64 = u32::MAX as u64;

/// The nonce of chunk `index`: seven zero bytes, the index as a `u32` in big
/// endian, and the final flag (`0x01` on the last chunk, `0x00` before it).
/// STREAM (ADR 0019 section 2.6).
pub(super) fn chunk_nonce(index: u32, is_final: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0_u8; NONCE_LEN];
    nonce[7..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(is_final);
    nonce
}

/// How many chunks hold a plaintext of `plaintext_len` bytes: `max(1,
/// ceil(len / 65536))`. An empty plaintext is one chunk of 0 bytes.
pub(super) fn chunk_count_for_plaintext(plaintext_len: usize) -> usize {
    plaintext_len.div_ceil(CHUNK_PLAINTEXT_LEN).max(1)
}

/// The canonical shape of a body (the bytes after the 35-byte header), read from
/// its length alone (ADR 0019 section 2.7 step 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BodyLayout {
    chunk_count: usize,
    plaintext_len: usize,
}

impl BodyLayout {
    /// The layout of a body of `body_len` bytes.
    ///
    /// With `F = 65 552`: `body_len < 16` is malformed; `body_len mod F` in
    /// `1..=15` is malformed (no room for a tag); `body_len mod F = 16` with
    /// `body_len > F` is an empty final chunk after a full one, which is not the
    /// canonical form (age's rule, vector E).
    ///
    /// # Errors
    ///
    /// [`HistoryError::Malformed`] for each of the three cases above.
    pub(super) fn from_body_len(body_len: usize) -> Result<Self, HistoryError> {
        if body_len < TAG_LEN {
            return Err(HistoryError::Malformed);
        }
        let last_chunk_len = body_len % FULL_CHUNK_LEN;
        if (1..TAG_LEN).contains(&last_chunk_len) {
            return Err(HistoryError::Malformed);
        }
        if last_chunk_len == TAG_LEN && body_len > FULL_CHUNK_LEN {
            return Err(HistoryError::Malformed);
        }
        let chunk_count = body_len.div_ceil(FULL_CHUNK_LEN);
        Ok(Self {
            chunk_count,
            plaintext_len: body_len - TAG_LEN * chunk_count,
        })
    }

    /// The number of chunks, at least 1.
    pub(super) fn chunk_count(self) -> usize {
        self.chunk_count
    }

    /// The plaintext length that the body implies.
    pub(super) fn plaintext_len(self) -> usize {
        self.plaintext_len
    }

    /// The plaintext length checked against the caller's cap and the format
    /// ceiling (ADR 0019 section 2.7 step 8).
    ///
    /// # Errors
    ///
    /// [`HistoryError::TooLarge`] above either.
    pub(super) fn check_plaintext_len(self, cap: u32) -> Result<(), HistoryError> {
        check_plaintext_len(self.plaintext_len, cap)
    }
}

/// `plaintext_len` against the caller's cap and the format ceiling (ADR 0019
/// section 2.7 step 8 for the reader, section 2.8 step 1 for the writer).
///
/// # Errors
///
/// [`HistoryError::TooLarge`] above either.
pub(super) fn check_plaintext_len(plaintext_len: usize, cap: u32) -> Result<(), HistoryError> {
    let len = u64::try_from(plaintext_len).map_err(|_| HistoryError::TooLarge)?;
    if len > FORMAT_CEILING || len > u64::from(cap) {
        return Err(HistoryError::TooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The body length of the canonical sealing of a plaintext of `n` bytes,
    /// spelled out from the format (ADR 0019 section 2.6) and not from
    /// [`BodyLayout`]: `n` bytes plus one tag per chunk, and at least one chunk.
    fn canonical_body_len(n: usize) -> usize {
        let full_chunks = n / CHUNK_PLAINTEXT_LEN;
        let rest = n % CHUNK_PLAINTEXT_LEN;
        let chunks = if rest == 0 {
            full_chunks.max(1)
        } else {
            full_chunks + 1
        };
        n + TAG_LEN * chunks
    }

    /// Step 7 of ADR 0019 section 2.7, checked against the set of lengths that
    /// the writer can produce: a body length is accepted exactly when some
    /// plaintext seals to it, so the reader accepts one encoding per plaintext
    /// and nothing else.
    #[test]
    fn a_body_length_is_accepted_exactly_when_some_plaintext_seals_to_it() {
        let sealable: BTreeSet<usize> = (0..=2 * CHUNK_PLAINTEXT_LEN + 40)
            .map(canonical_body_len)
            .collect();
        for body_len in 0..=2 * FULL_CHUNK_LEN + 40 {
            assert_eq!(
                BodyLayout::from_body_len(body_len).is_ok(),
                sealable.contains(&body_len),
                "body of {body_len} bytes"
            );
        }
    }

    #[test]
    fn the_layout_reads_the_chunk_count_and_the_plaintext_length_from_the_body() {
        for plaintext_len in [0, 1, 65_535, 65_536, 65_537, 131_072, 131_173] {
            let layout = BodyLayout::from_body_len(canonical_body_len(plaintext_len))
                .expect("a sealable length");
            assert_eq!(layout.plaintext_len(), plaintext_len);
            assert_eq!(
                layout.chunk_count(),
                chunk_count_for_plaintext(plaintext_len)
            );
        }
    }

    #[test]
    fn the_malformed_lengths_of_section_2_7_step_7_are_refused() {
        for body_len in [
            0,
            15,
            FULL_CHUNK_LEN + 1,
            FULL_CHUNK_LEN + 15,
            FULL_CHUNK_LEN + 16,
        ] {
            assert_eq!(
                BodyLayout::from_body_len(body_len),
                Err(HistoryError::Malformed),
                "body of {body_len} bytes"
            );
        }
        assert!(
            BodyLayout::from_body_len(TAG_LEN).is_ok(),
            "an empty plaintext"
        );
    }

    #[test]
    fn the_plaintext_length_is_checked_against_the_cap_inclusively() {
        assert_eq!(check_plaintext_len(100, 100), Ok(()));
        assert_eq!(check_plaintext_len(101, 100), Err(HistoryError::TooLarge));
        assert_eq!(check_plaintext_len(0, 0), Ok(()));
    }

    #[test]
    fn the_nonce_is_seven_zero_bytes_the_big_endian_index_and_the_final_flag() {
        assert_eq!(chunk_nonce(0, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            chunk_nonce(0x0102_0304, false),
            [0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0]
        );
        assert_eq!(chunk_nonce(2, true)[7..], [0, 0, 0, 2, 1]);
    }
}
