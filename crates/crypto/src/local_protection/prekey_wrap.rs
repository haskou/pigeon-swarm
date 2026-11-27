// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekeys of a device, sealed under the root key for the
//! `SQLCipher` store (spec §3.2: the private halves of the prekeys stay on the
//! device; spec §3.3: everything local is encrypted under the root key).
//!
//! ```text
//! sealed form     = version (1) ‖ nonce (12) ‖ AES-256-GCM ciphertext of the plaintext ‖ GCM tag (16)
//! plaintext       = signed prekey ‖ Kyber prekey ‖ retired (1) ‖ [retired pair]
//!                   ‖ count (1) ‖ count × one-time prekey
//!                   (one canonical form: `crate::prekeys::PrivatePrekeys::encode`)
//! AES-256-GCM key = the root key
//! AAD             = "pigeon.store.private-prekeys.v1" ‖ version ‖ registration_id (4, big endian)
//!                   ‖ device_id (1)
//! ```
//!
//! This is the **only** way the private prekeys leave the type, and they leave
//! encrypted: [`PrivatePrekeys::seal`] for the store to write,
//! [`PrivatePrekeys::open`] to read them back. There is no plaintext accessor.
//! The layout is the one of the sealed device key ([`super::device_key_wrap`]),
//! with another purpose string in the AAD and a variable-length body, so a
//! sealed set of prekeys cannot be opened as a device key or a database key,
//! or the other way round. The seal, the open and the AAD are in `seal::prekeys`;
//! this file keeps the checks of the record and the hedged nonce.
//!
//! **The registration id and the device id are in the AAD.** Both are public
//! and stored next to the sealed record, so nothing else would notice an edit
//! of one of them; `open` takes the pair the device state holds and the tag
//! only verifies for the pair the prekeys were sealed for, so the keys and the
//! pair stay one unit and a record moved to another device's row does not open.
//!
//! **The length says the shape.** The count and the retired byte are inside
//! the ciphertext, but each record holds exactly `FIXED + 69 × count` plaintext
//! bytes, plus 4963 with the retired pair, so `open` checks that the stored
//! length is one the encoder can produce (at most
//! [`crate::prekeys::MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys) before it
//! decrypts, and the retired byte and count read after the tag have to agree.
//!
//! **The nonce is hedged** (ADR 0013 row 24, section 3.2; domain
//! `pigeon.random.private-prekeys-nonce.v1`, ADR 0001 `[A18]`): `S` is the
//! client hedge key `HK` of the root key, `X` = `u32 BE len(plaintext) ‖
//! plaintext` (a variable-length plaintext, section 3.2), and the context
//! `u16 BE len(AAD) ‖ AAD`. The record is sealed again whenever a one-time
//! prekey is added or spent, so a root key seals it far more often than the
//! device key. With a working generator the nonce is a fresh uniform 96-bit
//! value (2^32 seals under one key is the bound, and a profile stays orders of
//! magnitude below it); under a generator stuck on one `R` it is a function of
//! (`HK`, plaintext, AAD), so two seals share a nonce only when they seal the
//! same prekeys for the same device, and then the records are identical.
//!
//! Residual risk, as for every secret in this crate: the AES key schedule and
//! the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section
//! 2.10 R1). The plaintext and the decrypted copy live in `Zeroizing` buffers
//! reserved at full size.

use subtle::ConstantTimeEq as _;

use super::RootKey;
use super::format::{NONCE_LEN, TAG_LEN};
use super::hedge_key::HedgeKey;
use super::seal::prekeys::{PREKEYS_AAD_LEN, open_prekeys, prekeys_aad, seal_prekeys};
use crate::device::DeviceId;
use crate::error::LocalProtectionError;
use crate::prekeys::{NotEncodable, PrivatePrekeys, plaintext_shape};
use crate::random;
use crate::registration_id::RegistrationId;

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
pub(super) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

/// Bytes before the ciphertext: the version and the nonce.
const HEADER_LEN: usize = 1 + NONCE_LEN;
/// Bytes around the plaintext: the header and the tag.
const OVERHEAD_LEN: usize = HEADER_LEN + TAG_LEN;

impl PrivatePrekeys {
    /// Seals these prekeys under `root_key` for the store, bound to their own
    /// registration id and device id, and checks that the result opens again to
    /// the same prekeys (the write check of ADR 0002 section 2.5 step 5).
    ///
    /// The result is not secret. It is a fresh record at every call while
    /// the generator works (a new hedged nonce, ADR 0013 row 24).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::TooManyOneTimePrekeys`] above
    /// [`crate::prekeys::MAX_HELD_ONE_TIME_PREKEYS`],
    /// [`LocalProtectionError::DuplicateOneTimePrekeyId`]
    /// when two one-time prekeys share an id, and
    /// [`LocalProtectionError::Internal`] (unreachable in practice: a registration
    /// id outside its range, or a write check that fails). A generator failure
    /// aborts the process instead (ADR 0013 section 3.6).
    pub fn seal(&self, root_key: &RootKey) -> Result<Vec<u8>, LocalProtectionError> {
        let registration_id = RegistrationId::new(self.registration_id)
            .map_err(|_| LocalProtectionError::Internal)?;
        let plaintext = self.encode().map_err(|refusal| match refusal {
            NotEncodable::TooManyOneTimePrekeys => LocalProtectionError::TooManyOneTimePrekeys,
            NotEncodable::DuplicateOneTimePrekeyId => {
                LocalProtectionError::DuplicateOneTimePrekeyId
            }
        })?;
        let associated_data = prekeys_aad(FORMAT_VERSION, registration_id, self.device_id);
        let nonce = hedged_nonce(root_key, &plaintext, &associated_data)?;
        let sealed = seal_prekeys(root_key, self, registration_id, &nonce)?;
        let reopened = Self::open(root_key, &sealed, registration_id, self.device_id)?;
        let same = reopened
            .encode()
            .is_ok_and(|again| bool::from(again.as_slice().ct_eq(plaintext.as_slice())));
        if same {
            Ok(sealed)
        } else {
            Err(LocalProtectionError::Internal)
        }
    }

    /// Opens sealed private prekeys with the root key just unlocked, for the
    /// device with `registration_id` and `device_id`.
    ///
    /// The order of the checks is fixed: the format version (ADR 0012 AG3 and
    /// AG4), then the length, then the tag, then the canonical form of the
    /// plaintext. A record of another version gets the version error whatever
    /// its length and reaches no AEAD.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first);
    /// [`LocalProtectionError::Malformed`] for an empty input, a length the
    /// writer cannot produce, or a plaintext that is not the one canonical
    /// encoding; [`LocalProtectionError::WrongPasswordOrFactor`] when the tag
    /// does not verify (another profile's root key, an edited record, or another
    /// `registration_id` or `device_id` than the ones the prekeys were sealed for).
    pub fn open(
        root_key: &RootKey,
        sealed: &[u8],
        registration_id: RegistrationId,
        device_id: DeviceId,
    ) -> Result<Self, LocalProtectionError> {
        let Some(&version) = sealed.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        let plaintext_len = sealed
            .len()
            .checked_sub(OVERHEAD_LEN)
            .filter(|len| plaintext_shape(*len).is_some())
            .ok_or(LocalProtectionError::Malformed)?;
        let (nonce, rest) = sealed[1..].split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(plaintext_len);
        open_prekeys(
            root_key,
            version,
            registration_id,
            device_id,
            nonce,
            body,
            tag,
        )
    }
}

/// The format version must lie in `[MIN_FORMAT_VERSION, FORMAT_VERSION]`
/// (ADR 0012 AG3 and AG4). Checked first, on the one cleartext byte.
const fn check_version(version: u8) -> Result<(), LocalProtectionError> {
    if version < MIN_FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

/// The nonce of ADR 0013 row 24: `S = HK` of `root_key`, `X` = `u32 BE
/// len(plaintext) ‖ plaintext` (written by `random::hedged_pieces`), context
/// `u16 BE len(AAD) ‖ AAD`, from a fresh `R`.
fn hedged_nonce(
    root_key: &RootKey,
    plaintext: &[u8],
    associated_data: &[u8; PREKEYS_AAD_LEN],
) -> Result<[u8; NONCE_LEN], LocalProtectionError> {
    let prefix =
        random::length_prefix(associated_data).map_err(|_| LocalProtectionError::Internal)?;
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut nonce = [0_u8; NONCE_LEN];
    random::hedged_pieces(
        random::PRIVATE_PREKEYS_NONCE_DOMAIN,
        hedge_key.expose(),
        &[plaintext],
        &[&prefix, associated_data],
        &mut nonce,
    )
    .map_err(|_| LocalProtectionError::Internal)?;
    Ok(nonce)
}

#[cfg(test)]
mod hedged_nonce_tests;
#[cfg(test)]
mod retired_tests;
#[cfg(test)]
mod retired_vector;
#[cfg(test)]
mod tests;
