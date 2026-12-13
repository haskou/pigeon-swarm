// SPDX-License-Identifier: AGPL-3.0-only
//! The wrap keys of the three unlock modes (ADR 0002 section 2.6, ADR 0008
//! section 2.9): `pigeon.unlock.v1`, `pigeon.unlock.nopw.v1` and
//! `pigeon.unlock.pwonly.v1`, each `HKDF-SHA256` to 32 bytes, derived in
//! `pigeon_crypto_primitives::unlock` straight into the AES-256-GCM key of the
//! key adapter.
//!
//! The mode and kind check runs before any of these, so a web reader never
//! reaches the factor-only key. The wrap key is a type: only `seal.rs` can make
//! the permission to read a [`WrapKey`], and only this file reads a `Factor`,
//! through the [`CombineUse`] it makes. This file is held by its digest in
//! `tests/capability_files.txt`. Notes: ADR 0002 section 2.12.2,
//! `kdf/combine.rs`.

use pigeon_crypto_primitives::password::PwKey;
use pigeon_crypto_primitives::unlock;
use pigeon_keys::aead::WrapKey as AeadWrapKey;
use zeroize::ZeroizeOnDrop;

use super::header::SALT_LEN;
use crate::factor::Factor;
use crate::kdf::KdfError;
use crate::local_protection::seal::WrapKeyRead;

/// This file's permission to read a `Factor`. Its field is private here, so no
/// other module reads its primitive through it.
pub(crate) struct CombineUse(());

/// The wrap key of one wrap: the AES-256-GCM key of the key adapter, made in
/// the primitive layer. A secret type: no `Debug`, `Display`, `Clone`,
/// `Serialize` or `Deref`; only `seal.rs` reads it.
pub(crate) struct WrapKey(AeadWrapKey);

impl ZeroizeOnDrop for WrapKey {}

impl WrapKey {
    /// The key adapter's key, for the AES-256-GCM of `seal.rs`.
    pub(crate) fn read(&self, _permission: WrapKeyRead) -> &AeadWrapKey {
        &self.0
    }

    /// A wrap key of the key adapter's key, for the tests of the sealer.
    #[cfg(test)]
    pub(crate) fn from_adapter_key(key: AeadWrapKey) -> Self {
        Self(key)
    }
}

/// The wrap key of the password-and-factor mode.
///
/// # Errors
///
/// [`KdfError::Internal`] never in practice (32 bytes is a valid HKDF
/// length); typed so that nothing panics.
pub(crate) fn password_and_factor(pw_key: &PwKey, factor: &Factor) -> Result<WrapKey, KdfError> {
    unlock::password_and_factor(pw_key, factor.read(CombineUse(())))
        .map(WrapKey)
        .map_err(|_| KdfError::Internal)
}

/// The wrap key of the factor-only mode (desktop, tier T0).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn factor_only(factor: &Factor, salt: &[u8; SALT_LEN]) -> Result<WrapKey, KdfError> {
    unlock::factor_only(factor.read(CombineUse(())), salt)
        .map(WrapKey)
        .map_err(|_| KdfError::Internal)
}

/// The wrap key of the password-only mode (tier T2).
///
/// # Errors
///
/// As [`password_and_factor`].
pub(crate) fn password_only(pw_key: &PwKey) -> Result<WrapKey, KdfError> {
    unlock::password_only(pw_key)
        .map(WrapKey)
        .map_err(|_| KdfError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    /// The hand-written `ZeroizeOnDrop` marker is bound to the field type: if
    /// the field stops being the key adapter's wrap key this does not compile.
    #[test]
    fn a_wrap_key_is_held_in_zeroize_on_drop_storage() {
        const _: fn(WrapKey) -> AeadWrapKey = |WrapKey(key)| key;
        assert_zeroize_on_drop::<AeadWrapKey>();
        assert_zeroize_on_drop::<WrapKey>();
    }
}
