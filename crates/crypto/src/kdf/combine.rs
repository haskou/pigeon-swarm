// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock labels and wrap keys (ADR 0002 section 2.6, ADR 0008 section
//! 2.9): `pigeon.unlock.v1` (IKM `pw_key ‖ factor`), `pigeon.unlock.nopw.v1`
//! (IKM factor, salt per wrap) and `pigeon.unlock.pwonly.v1` (IKM `pw_key`),
//! each `HKDF-SHA256` to 32 bytes.
//!
//! Each mode has its own label and IKM length, so no two modes share a wrap
//! key; password-only is never `pigeon.unlock.v1` over a zero factor (ADR 0008
//! section 2.3 rule 6). The mode and kind check runs before any of these, so a
//! web reader never reaches the factor-only key. `hkdf` wiping is as in
//! `crate::derive`. The wrap key is a type: only `seal.rs` can make the
//! permission to read a [`WrapKey`], and only this file reads a `PwKey` or a
//! `Factor`, through the [`CombineUse`] it makes. This file is held by its
//! digest in `tests/capability_files.txt`. Notes: ADR 0002 section 2.12.2,
//! `kdf/combine.rs`.

use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

use super::derivation::{PW_KEY_LEN, PwKey};
use super::header::SALT_LEN;
use crate::factor::Factor;
use crate::kdf::KdfError;
use crate::local_protection::seal::WrapKeyRead;
use crate::secret::Secret;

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

/// The wrap key of one wrap: an AES-256 key in a locked block. A secret type:
/// no `Debug`, `Display`, `Clone`, `Serialize` or `Deref`; only `seal.rs` reads it.
pub(crate) struct WrapKey(Secret<[u8; WRAP_KEY_LEN]>);

impl ZeroizeOnDrop for WrapKey {}

impl WrapKey {
    /// The bytes, for the AES-256-GCM of `seal.rs`.
    pub(crate) fn read(&self, _permission: WrapKeyRead) -> &[u8; WRAP_KEY_LEN] {
        self.0.expose()
    }

    /// A wrap key of the given bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; WRAP_KEY_LEN]) -> Self {
        let mut block = Secret::zeroed();
        block.fill_in_place().copy_from_slice(&bytes);
        Self(block)
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; WRAP_KEY_LEN] {
        self.0.expose()
    }
}

/// The wrap key of the password-and-factor mode.
///
/// # Errors
///
/// [`KdfError::Internal`] never in practice (32 bytes is a valid HKDF
/// length); typed so that nothing panics.
pub(crate) fn password_and_factor(pw_key: &PwKey, factor: &Factor) -> Result<WrapKey, KdfError> {
    let mut ikm = Secret::<[u8; PW_KEY_LEN + FACTOR_LEN]>::zeroed();
    let block = ikm.fill_in_place();
    block[..PW_KEY_LEN].copy_from_slice(pw_key.read(CombineUse(())));
    block[PW_KEY_LEN..].copy_from_slice(factor.read(CombineUse(())));
    expand(None, ikm.expose(), LABEL_UNLOCK)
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
    reason = "the wrap key is derived here and nowhere else"
)]
fn expand(salt: Option<&[u8]>, ikm: &[u8], label: &[u8]) -> Result<WrapKey, KdfError> {
    let mut wrap_key = Secret::<[u8; WRAP_KEY_LEN]>::zeroed();
    hkdf::Hkdf::<Sha256>::new(salt, ikm)
        .expand(label, wrap_key.fill_in_place())
        .map_err(|_| KdfError::Internal)?;
    Ok(WrapKey(wrap_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    /// The hand-written `ZeroizeOnDrop` marker is bound to the field type: if
    /// the field stops being the locked `Secret` block this does not compile.
    #[test]
    fn a_wrap_key_is_held_in_zeroize_on_drop_storage() {
        const _: fn(WrapKey) -> Secret<[u8; WRAP_KEY_LEN]> = |WrapKey(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; WRAP_KEY_LEN]>>();
        assert_zeroize_on_drop::<WrapKey>();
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
        assert_ne!(password_only.0.expose(), zero_factor.0.expose());
        let same_bytes_as_factor = Factor::from_test_bytes([0x5a_u8; FACTOR_LEN]);
        let factor_only = factor_only(&same_bytes_as_factor, &[0_u8; SALT_LEN]).expect("hkdf");
        assert_ne!(password_only.0.expose(), factor_only.0.expose());
    }
}
