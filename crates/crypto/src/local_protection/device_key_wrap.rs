// SPDX-License-Identifier: AGPL-3.0-only
//! The device authentication key, sealed under the root key for the
//! `SQLCipher` store (spec §3.2: the private half stays on the device; spec
//! §3.3: everything local is encrypted under the root key).
//!
//! ```text
//! wrapped form    = version (1) ‖ nonce (12) ‖ sealed key (32) ‖ GCM tag (16)   61 bytes
//! AES-256-GCM key = the root key
//! AAD             = "pigeon.store.device-auth-key.v1" ‖ version ‖ registration_id (4, big endian)
//! ```
//!
//! This is the **only** way the bytes of a [`DeviceAuthKey`] leave the type,
//! and they leave encrypted: [`DeviceAuthKey::wrap`] for the store to write,
//! [`DeviceAuthKey::open_sealed`] to read it back. There is no plaintext
//! accessor. The open lives in `device_auth.rs`, the file that owns the key
//! block, and decrypts straight into it; this file gives it only the public
//! parts of the record (nonce, sealed bytes, AAD), never a writable key block
//! (card PS-750). Only a [`DeviceAuthKey`] can be sealed here: the temporary
//! device key of a linking bundle is another type with no wrap.
//! The layout is the one of the wrapped database key
//! ([`super::database_key`]) with another purpose string in the AAD, so a
//! wrapped device key cannot be opened as a database key or the other way
//! round. The seal, the open and the AAD are in `seal.rs` (card PS-863).
//!
//! **The registration id is in the AAD.** The device's `registration_id`
//! (spec §3.2) is stored next to the wrapped key and is public, so nothing
//! else would notice an edit of it; with the id authenticated here, a record
//! whose id was changed does not open, and the key and the id stay one pair.
//!
//! **The nonce is hedged** (ADR 0013 row 23, section 3.2; domain
//! `pigeon.random.device-auth-key-nonce.v1`, ADR 0001 `[A17]`): `S` is the
//! client hedge key `HK` of the root key, `X` the 32 bytes of the key being
//! sealed, and the context `u16 BE len(AAD) ‖ AAD`. With a working generator
//! the nonce is a fresh uniform 96-bit value; under a generator stuck on one
//! `R` it is a function of (`HK`, key, AAD), so two wraps under one root key
//! share a nonce only when they seal the same key for the same registration
//! id, and then the two records are identical and leak nothing.

use subtle::ConstantTimeEq as _;

use super::RootKey;
use super::format::{NONCE_LEN, SEALED_LEN};
use super::hedge_key::HedgeKey;
use super::seal::{self, DEVICE_KEY_AAD_LEN, device_key_aad};
use crate::device_auth::DeviceAuthKey;
use crate::error::LocalProtectionError;
use crate::random;
use crate::registration_id::RegistrationId;

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
pub(super) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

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
        check_version(version)?;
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

/// The nonce of ADR 0013 row 23: `S = HK` of `root_key`, `X` = the 32 bytes
/// of `key`, context `u16 BE len(AAD) ‖ AAD`, from a fresh `R`.
fn hedged_nonce(
    root_key: &RootKey,
    key: &DeviceAuthKey,
    associated_data: &[u8; DEVICE_KEY_AAD_LEN],
) -> Result<[u8; NONCE_LEN], LocalProtectionError> {
    let prefix =
        random::length_prefix(associated_data).map_err(|_| LocalProtectionError::Internal)?;
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut nonce = [0_u8; NONCE_LEN];
    random::hedged(
        random::DEVICE_AUTH_KEY_NONCE_DOMAIN,
        hedge_key.expose(),
        key.expose(),
        &[&prefix, associated_data],
        &mut nonce,
    );
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_protection::database_key::{
        WrappedDatabaseKey, create_database_key, open_database_key,
    };
    use crate::random::tests::{counting, derive_with, kat, with_planted_r};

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
        let signature = opened.sign(b"challenge").expect("sign");
        assert_eq!(public.verify(b"challenge", &signature), Ok(()));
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
    fn an_edit_of_any_byte_is_refused() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = wrapped_new_key(&root_key);
        for index in 0..WrappedDeviceAuthKey::LEN {
            let mut edited = wrapped.to_bytes();
            edited[index] ^= 0x01;
            let result = WrappedDeviceAuthKey::from_bytes(&edited).and_then(|edited| {
                DeviceAuthKey::open_sealed(&root_key, &edited, registration_id())
            });
            assert!(result.is_err(), "edit at byte {index}");
        }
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

    #[test]
    fn the_version_is_checked_before_the_length() {
        let (_, wrapped) = wrapped_new_key(&RootKey::generate(None));
        assert_eq!(
            WrappedDeviceAuthKey::from_bytes(&[]).err(),
            Some(LocalProtectionError::Malformed)
        );
        assert_eq!(
            WrappedDeviceAuthKey::from_bytes(&[0, 1, 2]).err(),
            Some(LocalProtectionError::FormatVersionBelowFloor)
        );
        assert_eq!(
            WrappedDeviceAuthKey::from_bytes(&[2, 1, 2]).err(),
            Some(LocalProtectionError::FormatVersionUnknown)
        );
        assert_eq!(
            WrappedDeviceAuthKey::from_bytes(&wrapped.to_bytes()[..60]).err(),
            Some(LocalProtectionError::Malformed)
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

    fn nonce_context(associated_data: &[u8]) -> Vec<u8> {
        [
            random::length_prefix(associated_data)
                .expect("short")
                .as_slice(),
            associated_data,
        ]
        .concat()
    }

    /// ADR 0013 rule 3.8.2: the row 23 derivation against the OpenSSL known
    /// answer (`tests/vectors/hedge_kat_openssl.sh`, `R` = a0.., `HK` = 60..,
    /// `X` = the device key c0.., AAD for registration id 4242), also checked
    /// with Python `hmac`.
    #[test]
    fn the_nonce_derivation_matches_its_openssl_known_answer() {
        let nonce: [u8; NONCE_LEN] = derive_with(
            &counting::<32>(0xa0),
            random::DEVICE_AUTH_KEY_NONCE_DOMAIN,
            &counting::<32>(0x60),
            &counting::<32>(0xc0),
            &[&nonce_context(&device_key_aad(1, registration_id()))],
        );
        assert_eq!(nonce, kat::<NONCE_LEN>("device-auth-key-nonce"));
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
            random::DEVICE_AUTH_KEY_NONCE_DOMAIN,
            hedge_key.expose(),
            key.expose(),
            &[&nonce_context(&device_key_aad(
                FORMAT_VERSION,
                registration_id(),
            ))],
        );
        assert_eq!(nonce_of(&wrapped), expected);
    }

    /// ADR 0013 section 3.2 at the record level: a generator stuck on one `R`
    /// repeats a nonce only for the same key, registration id and root key
    /// (then the whole record is the same, which leaks nothing).
    #[test]
    fn a_constant_generator_repeats_a_nonce_only_for_the_same_input() {
        let root_key = RootKey::generate(None);
        let other_root = RootKey::generate(None);
        let key = DeviceAuthKey::generate_for_tests().expect("key");
        let other_key = DeviceAuthKey::generate_for_tests().expect("key");
        let other_id = RegistrationId::new(4243).expect("valid");
        let (same_1, same_2, another_key, another_id, another_root) =
            with_planted_r([0x77; 32], || {
                (
                    key.wrap(&root_key, registration_id()).expect("wrap"),
                    key.wrap(&root_key, registration_id()).expect("wrap"),
                    other_key.wrap(&root_key, registration_id()).expect("wrap"),
                    key.wrap(&root_key, other_id).expect("wrap"),
                    key.wrap(&other_root, registration_id()).expect("wrap"),
                )
            });
        assert_eq!(
            same_1.to_bytes(),
            same_2.to_bytes(),
            "same input, same record"
        );
        assert_ne!(nonce_of(&same_1), nonce_of(&another_key), "another key");
        assert_ne!(nonce_of(&same_1), nonce_of(&another_id), "another id");
        assert_ne!(
            nonce_of(&same_1),
            nonce_of(&another_root),
            "another root key"
        );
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
