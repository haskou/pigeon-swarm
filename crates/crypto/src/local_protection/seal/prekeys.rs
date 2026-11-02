// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed private prekeys, a variable-length body (part of [`super`]; card
//! PS-420).

use zeroize::Zeroizing;

use super::super::RootKey;
use super::super::format::{NONCE_LEN, TAG_LEN};
use super::super::key_material::RootKeyUse;
use super::super::prekey_wrap;
use super::{SealUse, decrypt_in_place, encrypt_in_place};
use crate::device::DeviceId;
use crate::error::LocalProtectionError;
use crate::prekeys::{FIXED_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, PrivatePrekeys};
use crate::registration_id::RegistrationId;

/// The purpose string of sealed private prekeys (ADR 0001 section 2.3 \[A4\], \[A18\]).
pub(in super::super) const PRIVATE_PREKEYS_AAD: &[u8] = b"pigeon.store.private-prekeys.v1";
/// Length of the AAD: purpose, version, registration id, device id.
pub(in super::super) const PREKEYS_AAD_LEN: usize = PRIVATE_PREKEYS_AAD.len() + 1 + 4 + 1;
/// Bytes before the ciphertext: the version and the nonce.
const HEADER_LEN: usize = 1 + NONCE_LEN;

/// The AAD of sealed prekeys: purpose string, the format `version` of the
/// record, the registration id, then the device id.
pub(in super::super) fn prekeys_aad(
    version: u8,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> [u8; PREKEYS_AAD_LEN] {
    let label = PRIVATE_PREKEYS_AAD.len();
    let mut aad = [0_u8; PREKEYS_AAD_LEN];
    aad[..label].copy_from_slice(PRIVATE_PREKEYS_AAD);
    aad[label] = version;
    aad[label + 1..label + 5].copy_from_slice(&registration_id.get().to_be_bytes());
    aad[label + 5] = device_id.get();
    aad
}

/// The whole record `version ‖ nonce ‖ ciphertext ‖ tag` of `prekeys`, bound to
/// their own registration id and device id.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice: the caller has
/// encoded the same prekeys and made the same registration id).
pub(in super::super) fn seal_prekeys(
    root_key: &RootKey,
    prekeys: &PrivatePrekeys,
    registration_id: RegistrationId,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, LocalProtectionError> {
    let plaintext = prekeys
        .encode()
        .map_err(|_| LocalProtectionError::Internal)?;
    seal_prekey_plaintext(
        root_key,
        prekey_wrap::FORMAT_VERSION,
        registration_id,
        prekeys.device_id,
        nonce,
        &plaintext,
    )
}

/// The record is built in a wiped buffer: the plaintext is copied in and
/// encrypted in place, so a failure part-way leaves no plaintext behind.
pub(super) fn seal_prekey_plaintext(
    root_key: &RootKey,
    version: u8,
    registration_id: RegistrationId,
    device_id: DeviceId,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, LocalProtectionError> {
    let mut record = Zeroizing::new(Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN));
    record.push(version);
    record.extend_from_slice(nonce);
    record.extend_from_slice(plaintext);
    let tag = encrypt_in_place(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        nonce,
        &prekeys_aad(version, registration_id, device_id),
        &mut record[HEADER_LEN..],
    )?;
    record.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *record))
}

/// A record of the prekey kind around any plaintext, for the tests of what the
/// reader does with the plaintext after the tag. Compiled for the tests only;
/// the label and the AAD are still built here.
#[cfg(test)]
pub(in super::super) fn seal_prekey_plaintext_for_tests(
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, LocalProtectionError> {
    seal_prekey_plaintext(
        root_key,
        prekey_wrap::FORMAT_VERSION,
        registration_id,
        device_id,
        nonce,
        plaintext,
    )
}

/// Opens private prekeys for the device with `registration_id` and `device_id`.
/// The plaintext never leaves this function: it is read as the one canonical
/// encoding of the prekeys, then dropped, and so wiped.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify;
/// [`LocalProtectionError::Malformed`] for a plaintext that is not the canonical
/// encoding.
pub(in super::super) fn open_prekeys(
    root_key: &RootKey,
    version: u8,
    registration_id: RegistrationId,
    device_id: DeviceId,
    nonce: &[u8],
    body: &[u8],
    tag: &[u8],
) -> Result<PrivatePrekeys, LocalProtectionError> {
    let plaintext = open_prekey_plaintext(
        root_key,
        version,
        registration_id,
        device_id,
        nonce,
        body,
        tag,
    )?;
    PrivatePrekeys::decode(&plaintext, registration_id.get(), device_id)
        .map_err(|_| LocalProtectionError::Malformed)
}

/// Decrypts `body` into a wiped buffer and verifies `tag` before the buffer is
/// returned. On a bad tag the buffer is dropped, and so wiped, here.
pub(super) fn open_prekey_plaintext(
    root_key: &RootKey,
    version: u8,
    registration_id: RegistrationId,
    device_id: DeviceId,
    nonce: &[u8],
    body: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LocalProtectionError> {
    debug_assert_eq!(tag.len(), TAG_LEN);
    debug_assert!(body.len() >= FIXED_PLAINTEXT_LEN);
    debug_assert!(body.len() <= MAX_PLAINTEXT_LEN);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(body.len()));
    plaintext.extend_from_slice(body);
    decrypt_in_place(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        nonce,
        &prekeys_aad(version, registration_id, device_id),
        &mut plaintext,
        tag,
    )?;
    Ok(plaintext)
}
