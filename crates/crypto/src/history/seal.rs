// SPDX-License-Identifier: AGPL-3.0-only
//! Writing a history object (ADR 0019 sections 2.4, 2.6 and 2.8).
//!
//! 1. Take only a padded plaintext ([`PaddedPlaintext`], section 2.11) and refuse
//!    one above the caller's cap or the format ceiling.
//! 2. Draw the object id (hedged, bound to the whole plaintext: section 2.4).
//! 3. Build the header, derive the object key, seal the chunks.
//! 4. Open what was just written with the reader before it leaves (the write
//!    check, as the wraps do): a fault while sealing must not lose history
//!    silently.
//!
//! The writer is not streaming: the object id is computed over the whole padded
//! plaintext and sits in the header, which is the AAD of chunk 0 (section 2.4).
//! AES-256-GCM is libsignal's own, through the key adapter
//! (`pigeon_keys::aead::seal_object`, the implementation `local_protection`
//! already uses).

use pigeon_keys::aead;
use zeroize::Zeroize as _;

use pigeon_crypto_primitives::random::hedge;

use super::chunks::{
    CHUNK_PLAINTEXT_LEN, TAG_LEN, check_plaintext_len, chunk_count_for_plaintext, chunk_nonce,
};
use super::error::HistoryError;
use super::keys::{HistoryKey, ObjectKey};
use super::object_id::{self, ProcessStamp};
use super::open::open_with_history_key;
use super::padded::PaddedPlaintext;
use super::{HEADER_LEN, HistoryHeader};
use crate::clock::Clock;
use crate::local_protection::hedge_key::HedgeKey;
use crate::seed::Seed;

/// Seals a padded plaintext into a stored history object of the current format.
///
/// `cap` is the product cap on the padded plaintext, a validated configuration
/// value that the caller passes on every call; there is no default (ADR 0019
/// section 2.7). `clock` gives the process start time that goes into the object
/// id context (ADR 0013 row 22). The object id is fresh on every call, so
/// sealing the same plaintext twice gives two different objects.
///
/// # Errors
///
/// [`HistoryError::TooLarge`] above the cap, [`HistoryError::ClockUnavailable`]
/// for a clock before 1970, and [`HistoryError::Internal`] if a primitive
/// refuses a fixed-size input or the object just written does not read back.
pub fn seal_object(
    seed: &Seed,
    hedge_key: &HedgeKey,
    clock: &dyn Clock,
    plaintext: &PaddedPlaintext,
    cap: u32,
) -> Result<Vec<u8>, HistoryError> {
    seal_hedged(seed, hedge_key.inner(), clock, plaintext, cap)
}

/// [`seal_object`] over the primitive layer's hedge key, which the unit tests
/// can make without an unlocked profile.
pub(super) fn seal_hedged(
    seed: &Seed,
    hedge_key: &hedge::HedgeKey,
    clock: &dyn Clock,
    plaintext: &PaddedPlaintext,
    cap: u32,
) -> Result<Vec<u8>, HistoryError> {
    check_plaintext_len(plaintext.len(), cap)?;
    let stamp = ProcessStamp::next(clock)?;
    let object_id = object_id::fresh(hedge_key, plaintext.as_bytes(), stamp)?;
    let header = HistoryHeader::current(object_id);
    let history_key = seed.history_key(header.key_version())?;
    seal_with_header(&history_key, &header, plaintext.as_bytes(), cap)
}

/// Steps 3 and 4 for a given header.
pub(super) fn seal_with_header(
    history_key: &HistoryKey,
    header: &HistoryHeader,
    plaintext: &[u8],
    cap: u32,
) -> Result<Vec<u8>, HistoryError> {
    let object_key = ObjectKey::derive(history_key, header)?;
    let object = seal_chunks(&object_key, &header.to_bytes(), plaintext)?;
    let read_back = open_with_history_key(history_key, &object, cap, Some(header.object_id()))
        .map_err(|_| HistoryError::Internal)?;
    if read_back.as_slice() != plaintext {
        return Err(HistoryError::Internal);
    }
    Ok(object)
}

/// The object for `header_bytes` and `plaintext`: the header, then the chunks
/// of section 2.6, each sealed with the header as its AAD. Taking the header as
/// bytes is what lets the `#[cfg(test)]` bypass tests feed an edited header.
pub(super) fn seal_chunks(
    object_key: &ObjectKey,
    header_bytes: &[u8; HEADER_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, HistoryError> {
    let chunk_count = chunk_count_for_plaintext(plaintext.len());
    let object_len = HEADER_LEN + plaintext.len() + TAG_LEN * chunk_count;
    let mut object = Vec::new();
    object
        .try_reserve_exact(object_len)
        .map_err(|_| HistoryError::TooLarge)?;
    object.extend_from_slice(header_bytes);
    for index in 0..chunk_count {
        let start = index * CHUNK_PLAINTEXT_LEN;
        let end = plaintext.len().min(start + CHUNK_PLAINTEXT_LEN);
        let is_final = index + 1 == chunk_count;
        let index = u32::try_from(index).map_err(|_| HistoryError::TooLarge)?;
        let nonce = chunk_nonce(index, is_final);
        let body_start = object.len();
        object.extend_from_slice(&plaintext[start..end]);
        // A refusal (a key or nonce of the wrong length, which the types rule
        // out) leaves the chunk in clear: it is wiped before the error returns.
        let tag = aead::seal_object(
            object_key.aead_key(),
            &nonce,
            header_bytes,
            &mut object[body_start..],
        )
        .map_err(|_| {
            object[body_start..].zeroize();
            HistoryError::Internal
        })?;
        object.extend_from_slice(&tag);
    }
    Ok(object)
}

/// Test-only entry that takes the object id (ADR 0019 section 2.9 test 1: "the
/// writer reproduces them byte for byte with the object id and plaintext of the
/// vector"). It does not exist in any other build.
#[cfg(test)]
pub(super) fn seal_with_object_id(
    history_key: &HistoryKey,
    object_id: [u8; super::OBJECT_ID_LEN],
    plaintext: &[u8],
    cap: u32,
) -> Result<Vec<u8>, HistoryError> {
    seal_with_header(
        history_key,
        &HistoryHeader::current(object_id),
        plaintext,
        cap,
    )
}
