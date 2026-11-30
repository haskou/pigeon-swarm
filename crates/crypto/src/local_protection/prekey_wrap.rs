// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekeys of a device, sealed under the root key for the
//! `SQLCipher` store (spec section 3.2: the private halves stay on the device;
//! spec section 3.3). AAD: `pigeon.store.private-prekeys.v1`, version,
//! registration id and device id.
//!
//! This is the only way the private prekeys leave the type, and they leave
//! encrypted: [`PrivatePrekeys::seal`] and [`PrivatePrekeys::open`]; no
//! plaintext accessor. The layout is the one of the sealed device key with
//! another purpose string, so a sealed set opens as nothing else. The
//! registration id and device id are in the AAD, so a record moved to another
//! device's row does not open. `open` checks before it decrypts that the length
//! is one the encoder can produce (at most
//! [`crate::prekeys::MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys). The nonce
//! is hedged (ADR 0013 row 24; ADR 0001 `[A18]`). Layout, bounds and the
//! residual risk: ADR 0014 section 2.6.3, `local_protection/prekey_wrap.rs`.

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
