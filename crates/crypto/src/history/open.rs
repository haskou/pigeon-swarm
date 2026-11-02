// SPDX-License-Identifier: AGPL-3.0-only
//! Reading a history object (ADR 0019 section 2.7).
//!
//! The order of the checks is the security property: everything that can be
//! decided from the bytes alone is decided first, and no key is derived until
//! all of it passed.
//!
//! 1. empty input: `Malformed`; 2. the format version on byte 0 alone; 3. fewer
//!    than 35 bytes: `Malformed`; 4. the cipher id; 5. the key version (steps 1
//!    to 5 are [`HistoryHeader::parse`]);
//! 6. the expected object id, if the caller has one;
//! 7. the body length against the canonical chunk layout, on the **full** object
//!    length (`parse` ignores the bytes after the header);
//! 8. the plaintext length against the caller's cap and the format ceiling;
//! 9. only now: derive the keys and open the chunks in order, one
//!    `AuthenticationFailed` for every chunk and every cause;
//! 10. the plaintext is returned only after every chunk, the final one included,
//!     verified. `Aes256GcmDecryption::decrypt` writes the plaintext before the
//!     tag is checked, so the buffer is a [`Zeroizing`] one that is wiped before
//!     any error leaves.

use zeroize::Zeroizing;

use super::chunks::{BodyLayout, FULL_CHUNK_LEN, TAG_LEN, chunk_nonce};
use super::error::HistoryError;
use super::keys::{HistoryKey, ObjectKey};
use super::{HEADER_LEN, HistoryHeader, OBJECT_ID_LEN};
use crate::seed::Seed;

/// Opens a stored history object with the account's seed and returns the padded
/// plaintext.
///
/// `cap` is the product cap on the padded plaintext (a validated configuration
/// value; no default). `expected_object_id` is the object id that the reference
/// to this object named, when it was reached through one (step 6).
///
/// # Errors
///
/// The header errors of [`HistoryHeader::parse`], [`HistoryError::ObjectIdMismatch`],
/// [`HistoryError::Malformed`] for a body length that has no canonical chunk
/// layout, [`HistoryError::TooLarge`] above `cap`, and
/// [`HistoryError::AuthenticationFailed`] when any chunk does not verify.
pub fn open_object(
    seed: &Seed,
    object: &[u8],
    cap: u32,
    expected_object_id: Option<&[u8; OBJECT_ID_LEN]>,
) -> Result<Zeroizing<Vec<u8>>, HistoryError> {
    let checked = check_before_any_key(object, cap, expected_object_id)?;
    let history_key = seed.history_key(checked.header.key_version())?;
    open_checked(&history_key, object, &checked)
}

/// [`open_object`] with an already derived `HistoryKey`: the write check of the
/// writer, which holds the key.
pub(super) fn open_with_history_key(
    history_key: &HistoryKey,
    object: &[u8],
    cap: u32,
    expected_object_id: Option<&[u8; OBJECT_ID_LEN]>,
) -> Result<Zeroizing<Vec<u8>>, HistoryError> {
    let checked = check_before_any_key(object, cap, expected_object_id)?;
    open_checked(history_key, object, &checked)
}

/// What steps 1 to 8 established about an object.
struct Checked {
    header: HistoryHeader,
    layout: BodyLayout,
}

/// Steps 1 to 8 of ADR 0019 section 2.7: nothing here derives a key.
fn check_before_any_key(
    object: &[u8],
    cap: u32,
    expected_object_id: Option<&[u8; OBJECT_ID_LEN]>,
) -> Result<Checked, HistoryError> {
    let header = HistoryHeader::parse(object)?;
    if expected_object_id.is_some_and(|expected| expected != header.object_id()) {
        return Err(HistoryError::ObjectIdMismatch);
    }
    let layout = BodyLayout::from_body_len(object.len() - HEADER_LEN)?;
    layout.check_plaintext_len(cap)?;
    Ok(Checked { header, layout })
}

/// Step 9 for a checked object.
fn open_checked(
    history_key: &HistoryKey,
    object: &[u8],
    checked: &Checked,
) -> Result<Zeroizing<Vec<u8>>, HistoryError> {
    let object_key = ObjectKey::derive(history_key, &checked.header)?;
    let (header_bytes, body) = object.split_at(HEADER_LEN);
    open_chunks(&object_key, header_bytes, body, checked.layout)
}

/// Opens the chunks of `body` in order under `aad` and returns the plaintext
/// only if every one verified (step 10). The AAD is a slice so that the
/// `#[cfg(test)]` bypass tests can feed the header bytes of an edited object.
#[expect(
    clippy::disallowed_types,
    reason = "PS-863: the AEAD of ADR 0019 section 2.2, under an object key only"
)]
pub(super) fn open_chunks(
    object_key: &ObjectKey,
    aad: &[u8],
    body: &[u8],
    layout: BodyLayout,
) -> Result<Zeroizing<Vec<u8>>, HistoryError> {
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(layout.plaintext_len())
        .map_err(|_| HistoryError::TooLarge)?;
    let chunk_count = layout.chunk_count();
    for (index, chunk) in body.chunks(FULL_CHUNK_LEN).enumerate() {
        let is_final = index + 1 == chunk_count;
        let index = u32::try_from(index).map_err(|_| HistoryError::TooLarge)?;
        let ciphertext_len = chunk
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(HistoryError::Malformed)?;
        let (ciphertext, tag) = chunk.split_at(ciphertext_len);
        let start = plaintext.len();
        plaintext.extend_from_slice(ciphertext);
        let mut decryption = signal_crypto::Aes256GcmDecryption::new(
            object_key.expose(),
            &chunk_nonce(index, is_final),
            aad,
        )
        .map_err(|_| HistoryError::Internal)?;
        decryption.decrypt(&mut plaintext[start..]);
        decryption
            .verify_tag(tag)
            .map_err(|_| HistoryError::AuthenticationFailed)?;
    }
    Ok(plaintext)
}
