// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock labels and wrap keys (ADR 0002 section 2.6, ADR 0008 section 2.9).
//!
//! ```text
//! pigeon.unlock.v1        IKM = pw_key ‖ factor (64 B)  salt = none
//! pigeon.unlock.nopw.v1   IKM = factor (32 B)           salt = the 16-byte per-wrap salt
//! pigeon.unlock.pwonly.v1 IKM = pw_key (32 B)           salt = none
//! wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), label, 32), SHA-256
//! ```
//!
//! Each mode has its own label and IKM length, so no two modes can share a
//! wrap key; in particular password-only is never `pigeon.unlock.v1` over a
//! zero factor (ADR 0008 section 2.3 rule 6). The mode/kind check of ADR 0008
//! section 2.9 runs before any of these (`local_protection`), so a web reader
//! never reaches the factor-only key. `hkdf` state wiping is as read in
//! `crate::derive` (ADR 0001 rule 10): the HMAC states are wiped on drop, one
//! stack copy of the PRK and of the last block stays.
//!
//! **The wrap key is a type (card PS-863).** A child of `local_protection` that
//! holds the `Secrets` of an unlock can derive the wrap key again, so its bytes
//! would decrypt the key file and give the root key. Only `seal.rs` can make the
//! permission to read a [`WrapKey`]; only this file reads a `PwKey` or a `Factor`,
//! through the [`CombineUse`] it makes. The content of this file is held by its
//! reviewed digest in `tests/capability_files.txt`.

use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::derivation::{PW_KEY_LEN, PwKey};
use super::header::SALT_LEN;
use crate::factor::Factor;
use crate::kdf::KdfError;
use crate::local_protection::seal::WrapKeyRead;

/// `info` of the password-and-factor wrap key (ADR 0002 section 2.6).
pub(crate) const LABEL_UNLOCK: &[u8] = b"pigeon.unlock.v1";
/// `info` of the factor-only wrap key, desktop only (ADR 0002 section 2.6).
pub(crate) const LABEL_UNLOCK_NO_PASSWORD: &[u8] = b"pigeon.unlock.nopw.v1";
/// `info` of the password-only (tier T2) wrap key (ADR 0008 section 2.9).
pub(crate) const LABEL_UNLOCK_PASSWORD_ONLY: &[u8] = b"pigeon.unlock.pwonly.v1";

/// Length of a factor (ADR 0002 section 2.6, ADR 0008 section 2.1).
pub(crate) const FACTOR_LEN: usize = 32;
/// Length of a wrap key: an AES-256 key.
pub(crate) const WRAP_KEY_LEN: usize = 32;

/// This file's permission to read a `PwKey` and a `Factor`. Its field is private
/// here, so no other module reads their bytes through it.
pub(crate) struct CombineUse(());

/// The wrap key of one wrap: an AES-256 key in a zeroizing block. A secret type:
/// no `Debug`, `Display`, `Clone`, `Serialize` or `Deref`; only `seal.rs` reads it.
pub(crate) struct WrapKey(Zeroizing<[u8; WRAP_KEY_LEN]>);

impl ZeroizeOnDrop for WrapKey {}

impl WrapKey {
    /// The bytes, for the AES-256-GCM of `seal.rs`.
    pub(crate) fn read(&self, _permission: WrapKeyRead) -> &[u8; WRAP_KEY_LEN] {
        &self.0
    }

    /// A wrap key of the given bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; WRAP_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; WRAP_KEY_LEN] {
        &self.0
    }
}

/// The wrap key of the password-and-factor mode.
///
/// # Errors
///
/// [`KdfError::Internal`] never in practice (32 bytes is a valid HKDF
/// length); typed so that nothing panics.
pub(crate) fn password_and_factor(pw_key: &PwKey, factor: &Factor) -> Result<WrapKey, KdfError> {
    let mut ikm = Zeroizing::new([0_u8; PW_KEY_LEN + FACTOR_LEN]);
    ikm[..PW_KEY_LEN].copy_from_slice(pw_key.read(CombineUse(())));
    ikm[PW_KEY_LEN..].copy_from_slice(factor.read(CombineUse(())));
    expand(None, &ikm[..], LABEL_UNLOCK)
}

/// The wrap key of the factor-only mode (desktop, tier T0).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn factor_only(factor: &Factor, salt: &[u8; SALT_LEN]) -> Result<WrapKey, KdfError> {
    expand(
        Some(salt),
        factor.read(CombineUse(())),
        LABEL_UNLOCK_NO_PASSWORD,
    )
}

/// The wrap key of the password-only mode (tier T2).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn password_only(pw_key: &PwKey) -> Result<WrapKey, KdfError> {
    expand(
        None,
        pw_key.read(CombineUse(())),
        LABEL_UNLOCK_PASSWORD_ONLY,
    )
}

#[expect(
    clippy::disallowed_types,
    reason = "PS-863: the wrap key is derived here and nowhere else"
)]
fn expand(salt: Option<&[u8]>, ikm: &[u8], label: &[u8]) -> Result<WrapKey, KdfError> {
    let mut wrap_key = Zeroizing::new([0_u8; WRAP_KEY_LEN]);
    hkdf::Hkdf::<Sha256>::new(salt, ikm)
        .expand(label, &mut wrap_key[..])
        .map_err(|_| KdfError::Internal)?;
    Ok(WrapKey(wrap_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand-written `ZeroizeOnDrop` marker is bound to the field type (review
    /// SL-R-PS021 finding 2): if the field stops being a zeroizing block this does
    /// not compile.
    #[test]
    fn a_wrap_key_is_held_in_zeroize_on_drop_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(WrapKey) -> Zeroizing<[u8; WRAP_KEY_LEN]> = |key| key.0;
        assert_zeroize_on_drop::<Zeroizing<[u8; WRAP_KEY_LEN]>>();
        assert_zeroize_on_drop::<WrapKey>();
    }

    #[test]
    fn the_labels_are_the_registered_ascii_strings() {
        assert_eq!(LABEL_UNLOCK, b"pigeon.unlock.v1");
        assert_eq!(LABEL_UNLOCK.len(), 16);
        assert_eq!(LABEL_UNLOCK_NO_PASSWORD, b"pigeon.unlock.nopw.v1");
        assert_eq!(LABEL_UNLOCK_PASSWORD_ONLY, b"pigeon.unlock.pwonly.v1");
        assert_eq!(LABEL_UNLOCK_PASSWORD_ONLY.len(), 23);
    }

    /// ADR 0008 section 2.3 rule 6, test
    /// `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor`.
    #[test]
    fn password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor() {
        let pw_key = PwKey::from_test_bytes([0x5a_u8; PW_KEY_LEN]);
        let password_only = password_only(&pw_key).expect("hkdf");
        let zero_factor =
            password_and_factor(&pw_key, &Factor::from_test_bytes([0_u8; FACTOR_LEN]))
                .expect("hkdf");
        assert_ne!(*password_only.0, *zero_factor.0);
        let same_bytes_as_factor = Factor::from_test_bytes([0x5a_u8; FACTOR_LEN]);
        let factor_only = factor_only(&same_bytes_as_factor, &[0_u8; SALT_LEN]).expect("hkdf");
        assert_ne!(*password_only.0, *factor_only.0);
    }
}
