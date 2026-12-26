// SPDX-License-Identifier: AGPL-3.0-only
//! The device authentication key, sealed under the root key for the `SQLCipher`
//! store (spec section 3.2: the private half stays on the device; spec section
//! 3.3): 61 bytes, AAD `pigeon.store.device-auth-key.v1`, version and
//! registration id.
//!
//! This is the only way the bytes of a [`DeviceAuthKey`] leave the type, and
//! they leave encrypted: [`DeviceAuthKey::wrap`] and
//! [`DeviceAuthKey::open_sealed`]; no plaintext accessor. The open lives in
//! `device_auth.rs` and decrypts straight into its key block; this file gives
//! it only the public parts of the record. The temporary device key of a
//! linking bundle has no wrap. The registration id is in the AAD, so a record
//! whose id was changed does not open. The nonce is hedged (ADR 0013 row 23;
//! ADR 0001 `[A17]`). Layout and reasons: ADR 0013 section 3.9,
//! `local_protection/device_key_wrap.rs`.

use subtle::ConstantTimeEq as _;

use super::RootKey;
use super::format::{NONCE_LEN, SEALED_LEN};
use super::hedge_key::HedgeKey;
use super::seal::{self, DEVICE_KEY_AAD_LEN, device_key_aad};
use crate::device_auth::DeviceAuthKey;
use crate::error::LocalProtectionError;
use crate::random::HedgeDomain;
use crate::registration_id::RegistrationId;
use crate::version_window::VersionWindow;
use pigeon_crypto_primitives::random::hedge::hedged;

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
pub(super) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
/// The versions this reader accepts (ADR 0012 AG3 and AG4), checked first, on
/// the one cleartext byte.
const VERSIONS: VersionWindow = VersionWindow::new::<MIN_FORMAT_VERSION, FORMAT_VERSION>();

/// A wrapped device authentication key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedDeviceAuthKey([u8; WrappedDeviceAuthKey::LEN]);

impl WrappedDeviceAuthKey {
    /// The exact length of the stored form.
    pub const LEN: usize = 1 + NONCE_LEN + SEALED_LEN;

    /// Reads a stored wrapped key: a version inside the reader's window
    /// first, then the exact length, so a wrap of another version gets the
    /// version error whatever its length and reaches no AEAD (ADR 0012 AG3
    /// and AG4).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first), and
    /// [`LocalProtectionError::Malformed`] for an empty input or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        let Some(&version) = bytes.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        VERSIONS.check_wrap(version)?;
        let bytes: [u8; Self::LEN] = bytes
            .try_into()
            .map_err(|_| LocalProtectionError::Malformed)?;
        Ok(Self(bytes))
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// The format version byte of the record, the one its AAD was built with:
    /// the opener reads it, so a later v2 reader still opens a v1 record.
    pub(super) const fn version(&self) -> u8 {
        self.0[0]
    }

    /// The nonce of the record, for the opener. Public data, stored in clear.
    pub(super) fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&self.0[1..=NONCE_LEN]);
        nonce
    }

    /// The sealed key and its tag, for the opener. Ciphertext, not secret.
    pub(super) fn sealed(&self) -> [u8; SEALED_LEN] {
        let mut sealed = [0_u8; SEALED_LEN];
        sealed.copy_from_slice(&self.0[1 + NONCE_LEN..]);
        sealed
    }

    /// A record of any version, past the reader's window, for the test that an
    /// opener takes the version from the record. Compiled for the tests only.
    #[cfg(test)]
    pub(super) const fn from_test_record(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }
}

impl DeviceAuthKey {
    /// Seals this key under `root_key` for the store, bound to the device's
    /// `registration_id`, with a nonce hedged with `HK` and bound to the key
    /// and the AAD (ADR 0013 row 23), and checks that the result opens again to
    /// the same key (the write check of ADR 0002 section 2.5 step 5).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice). A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn wrap(
        &self,
        root_key: &RootKey,
        registration_id: RegistrationId,
    ) -> Result<WrappedDeviceAuthKey, LocalProtectionError> {
        let associated_data = device_key_aad(FORMAT_VERSION, registration_id);
        let nonce = hedged_nonce(root_key, self, &associated_data)?;
        let sealed = seal::seal_device_key(root_key, self, registration_id, &nonce)?;
        let mut bytes = [0_u8; WrappedDeviceAuthKey::LEN];
        bytes[0] = FORMAT_VERSION;
        bytes[1..=NONCE_LEN].copy_from_slice(&nonce);
        bytes[1 + NONCE_LEN..].copy_from_slice(&sealed);
        let wrapped = WrappedDeviceAuthKey(bytes);
        let reopened = Self::open_sealed(root_key, &wrapped, registration_id)?;
        if bool::from(reopened.expose().ct_eq(self.expose())) {
            Ok(wrapped)
        } else {
            Err(LocalProtectionError::Internal)
        }
    }
}

/// The nonce of ADR 0013 row 23: `S = HK` of `root_key`, `X` = the 32 bytes
/// of `key`, context `u16 BE len(AAD) ‖ AAD`, from a fresh `R`.
fn hedged_nonce(
    root_key: &RootKey,
    key: &DeviceAuthKey,
    associated_data: &[u8; DEVICE_KEY_AAD_LEN],
) -> Result<[u8; NONCE_LEN], LocalProtectionError> {
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut nonce = [0_u8; NONCE_LEN];
    hedged(
        HedgeDomain::DeviceAuthKeyNonce,
        hedge_key.inner(),
        key.expose(),
        &[associated_data],
        &mut nonce,
    )
    .map_err(|_| LocalProtectionError::Internal)?;
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

    use super::*;
    use crate::local_protection::database_key::{
        WrappedDatabaseKey, create_database_key, open_database_key,
    };
    use crate::random::tests::{derive_with, with_planted_r};

    fn registration_id() -> RegistrationId {
        RegistrationId::new(4242).expect("valid")
    }

    fn wrapped_new_key(root_key: &RootKey) -> (DeviceAuthKey, WrappedDeviceAuthKey) {
        let key = DeviceAuthKey::generate_for_tests().expect("key");
        let wrapped = key.wrap(root_key, registration_id()).expect("wrap");
        (key, wrapped)
    }

    #[test]
    fn a_wrapped_device_key_opens_with_its_root_key_and_signs_as_before() {
        let root_key = RootKey::generate(None);
        let (key, wrapped) = wrapped_new_key(&root_key);
        let reread = WrappedDeviceAuthKey::from_bytes(&wrapped.to_bytes()).expect("round trip");
        let opened =
            DeviceAuthKey::open_sealed(&root_key, &reread, registration_id()).expect("open");
        assert_eq!(opened.public_key(), key.public_key());
        let public = key.public_key().expect("public");
        let signature = opened
            .sign(SESSION_BINDING_DOMAIN, b"challenge")
            .expect("sign");
        assert_eq!(
            public.verify(SESSION_BINDING_DOMAIN, b"challenge", &signature),
            Ok(())
        );
    }

    #[test]
    fn another_root_key_does_not_open_it() {
        let (_, wrapped) = wrapped_new_key(&RootKey::generate(None));
        assert_eq!(
            DeviceAuthKey::open_sealed(&RootKey::generate(None), &wrapped, registration_id()).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    #[test]
    fn another_registration_id_does_not_open_it() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = wrapped_new_key(&root_key);
        let other = RegistrationId::new(4243).expect("valid");
        assert_eq!(
            DeviceAuthKey::open_sealed(&root_key, &wrapped, other).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    #[test]
    fn the_stored_form_does_not_contain_the_key_and_differs_per_wrap() {
        let root_key = RootKey::generate(None);
        let key = DeviceAuthKey::generate_for_tests().expect("key");
        let first = key.wrap(&root_key, registration_id()).expect("wrap");
        let second = key.wrap(&root_key, registration_id()).expect("wrap");
        assert_ne!(
            first.to_bytes(),
            second.to_bytes(),
            "a fresh nonce per wrap"
        );
        let secret = *key.expose();
        assert!(
            !first
                .to_bytes()
                .windows(secret.len())
                .any(|window| window == secret)
        );
    }

    /// The purpose string is in the AAD, so a wrapped device key is not a
    /// wrapped database key (same root key, same version byte, other purpose).
    #[test]
    fn a_wrapped_device_key_is_not_a_wrapped_database_key() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = wrapped_new_key(&root_key);
        let as_database_key =
            WrappedDatabaseKey::from_bytes(&wrapped.to_bytes()).expect("same layout");
        assert_eq!(
            open_database_key(&root_key, &as_database_key).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
        let (_, database_wrap) = create_database_key(&root_key).expect("create");
        let as_device_key =
            WrappedDeviceAuthKey::from_bytes(&database_wrap.to_bytes()).expect("same layout");
        assert_eq!(
            DeviceAuthKey::open_sealed(&root_key, &as_device_key, registration_id()).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    fn nonce_of(wrapped: &WrappedDeviceAuthKey) -> [u8; NONCE_LEN] {
        wrapped.nonce()
    }

    /// Wiring: the nonce in a record is the hedged derivation of the root
    /// key's `HK`, the sealed key and the record's AAD.
    #[test]
    fn the_nonce_of_a_record_is_the_hedged_derivation_of_its_key_and_aad() {
        let root_key = RootKey::generate(None);
        let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
        let key = DeviceAuthKey::generate_for_tests().expect("key");
        let r = [0x3a_u8; 32];
        let wrapped = with_planted_r(r, || key.wrap(&root_key, registration_id())).expect("wrap");
        let expected: [u8; NONCE_LEN] = derive_with(
            &r,
            HedgeDomain::DeviceAuthKeyNonce,
            hedge_key.test_bytes(),
            key.expose(),
            &[&device_key_aad(FORMAT_VERSION, registration_id())],
        );
        assert_eq!(nonce_of(&wrapped), expected);
    }

    #[test]
    fn the_aad_is_purpose_then_version_then_the_registration_id() {
        let mut expected = b"pigeon.store.device-auth-key.v1".to_vec();
        expected.push(1);
        expected.extend_from_slice(&4242_u32.to_be_bytes());
        assert_eq!(
            device_key_aad(1, registration_id()).as_slice(),
            expected.as_slice()
        );
    }
}
