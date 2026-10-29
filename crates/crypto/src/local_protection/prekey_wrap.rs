// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekeys of a device, sealed under the root key for the
//! `SQLCipher` store (spec §3.2: the private halves of the prekeys stay on the
//! device; spec §3.3: everything local is encrypted under the root key). Card
//! PS-420.
//!
//! ```text
//! sealed form     = version (1) ‖ nonce (12) ‖ AES-256-GCM ciphertext of the plaintext ‖ GCM tag (16)
//! plaintext       = signed prekey ‖ Kyber prekey ‖ count (1) ‖ count × one-time prekey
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
//! or the other way round. The seal and the open are libsignal's AES-256-GCM
//! through `signal_crypto`, as in the sealed root key and database key.
//!
//! **The registration id and the device id are in the AAD.** Both are public
//! and stored next to the sealed record, so nothing else would notice an edit
//! of one of them; `open` takes the pair the device state holds and the tag
//! only verifies for the pair the prekeys were sealed for, so the keys and the
//! pair stay one unit and a record moved to another device's row does not open.
//!
//! **The length says the count.** The count is inside the ciphertext, but each
//! record holds exactly `FIXED + 69 × count` plaintext bytes, so `open`
//! checks that the stored length is one the encoder can produce (at most
//! [`crate::prekeys::MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys) before it decrypts, and the
//! count read after the tag has to agree with it.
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

use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::RootKey;
use super::format::{NONCE_LEN, TAG_LEN};
use super::hedge_key::HedgeKey;
use crate::device::DeviceId;
use crate::error::LocalProtectionError;
use crate::prekeys::{
    FIXED_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, NotEncodable, PrivatePrekeys, one_time_count_for_len,
};
use crate::random;
use crate::registration_id::RegistrationId;

/// The purpose string at the start of the AAD (registered in ADR 0001
/// section 2.3 [A4], amendment [A18]).
const PRIVATE_PREKEYS_AAD: &[u8] = b"pigeon.store.private-prekeys.v1";
/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

/// Bytes before the ciphertext: the version and the nonce.
const HEADER_LEN: usize = 1 + NONCE_LEN;
/// Bytes around the plaintext: the header and the tag.
const OVERHEAD_LEN: usize = HEADER_LEN + TAG_LEN;
/// Length of the AAD: purpose string, format version, registration id, device id.
const AAD_LEN: usize = PRIVATE_PREKEYS_AAD.len() + 1 + 4 + 1;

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
        let associated_data = aad(FORMAT_VERSION, registration_id, self.device_id);
        let nonce = hedged_nonce(root_key, &plaintext, &associated_data)?;
        let sealed = seal_plaintext(root_key, &nonce, &associated_data, &plaintext)?;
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
            .filter(|len| one_time_count_for_len(*len).is_some())
            .ok_or(LocalProtectionError::Malformed)?;
        let (nonce, rest) = sealed[1..].split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(plaintext_len);
        let plaintext = open_plaintext(
            root_key,
            nonce,
            &aad(version, registration_id, device_id),
            body,
            tag,
        )?;
        Self::decode(&plaintext, registration_id.get(), device_id)
            .map_err(|_| LocalProtectionError::Malformed)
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

/// The AAD: purpose string, the format `version` of the record (read from the
/// record when opening, so a later v2 reader still opens a v1 record), the
/// registration id, then the device id.
fn aad(version: u8, registration_id: RegistrationId, device_id: DeviceId) -> [u8; AAD_LEN] {
    let label = PRIVATE_PREKEYS_AAD.len();
    let mut aad = [0_u8; AAD_LEN];
    aad[..label].copy_from_slice(PRIVATE_PREKEYS_AAD);
    aad[label] = version;
    aad[label + 1..label + 5].copy_from_slice(&registration_id.get().to_be_bytes());
    aad[label + 5] = device_id.get();
    aad
}

/// The nonce of ADR 0013 row 24: `S = HK` of `root_key`, `X` = `u32 BE
/// len(plaintext) ‖ plaintext` (written by `random::hedged_pieces`), context
/// `u16 BE len(AAD) ‖ AAD`, from a fresh `R`.
fn hedged_nonce(
    root_key: &RootKey,
    plaintext: &[u8],
    associated_data: &[u8; AAD_LEN],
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

/// Encrypts `plaintext` and returns the record `version ‖ nonce ‖ ciphertext ‖ tag`.
///
/// The record is built in a wiped buffer: the plaintext is copied in and
/// encrypted in place, so a failure part-way leaves no plaintext behind.
fn seal_plaintext(
    root_key: &RootKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, LocalProtectionError> {
    let mut record = Zeroizing::new(Vec::with_capacity(plaintext.len() + OVERHEAD_LEN));
    record.push(FORMAT_VERSION);
    record.extend_from_slice(nonce);
    record.extend_from_slice(plaintext);
    let mut encryption = Aes256GcmEncryption::new(root_key.expose(), nonce, aad)
        .map_err(|_| LocalProtectionError::Internal)?;
    encryption.encrypt(&mut record[HEADER_LEN..]);
    record.extend_from_slice(&encryption.compute_tag());
    Ok(std::mem::take(&mut *record))
}

/// Decrypts `body` into a wiped buffer and verifies `tag` before the buffer is
/// returned. On a bad tag the buffer is dropped, and so wiped, here.
fn open_plaintext(
    root_key: &RootKey,
    nonce: &[u8],
    aad: &[u8],
    body: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LocalProtectionError> {
    debug_assert_eq!(tag.len(), TAG_LEN);
    debug_assert!(body.len() >= FIXED_PLAINTEXT_LEN);
    debug_assert!(body.len() <= MAX_PLAINTEXT_LEN);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(body.len()));
    plaintext.extend_from_slice(body);
    let mut decryption = Aes256GcmDecryption::new(root_key.expose(), nonce, aad)
        .map_err(|_| LocalProtectionError::Internal)?;
    decryption.decrypt(&mut plaintext);
    decryption
        .verify_tag(tag)
        .map_err(|_| LocalProtectionError::WrongPasswordOrFactor)?;
    Ok(plaintext)
}

#[cfg(test)]
mod hedged_nonce_tests;
#[cfg(test)]
mod tests;
