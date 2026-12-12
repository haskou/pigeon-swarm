// SPDX-License-Identifier: AGPL-3.0-only
//! The client hedge key `HK` of ADR 0013 (section 3.2, row 4). The one
//! derivation from the root key, so this file makes a `RootKeyUse::Hedge`;
//! its content is held by its reviewed digest in `tests/capability_files.txt`.

use pigeon_crypto_primitives::random::hedge as primitive;
use zeroize::ZeroizeOnDrop;

use super::RootKey;
use super::key_material::RootKeyUse;
use crate::error::LocalProtectionError;

/// The client hedge key `HK` (ADR 0013 section 3.2, row 4):
/// `HKDF-Expand(HKDF-Extract(salt = none, IKM = root key), "pigeon.random.hedge-key.v1", 32)`.
///
/// The secret `S` of every hedged value this crate makes while a profile is
/// unlocked (wrap salts and nonces, the database key and its nonce, the
/// device auth key and the nonces of its wrap and of the sealed private
/// prekeys, the mailbox keys and their seal nonces). It is
/// derived when needed and never stored; deriving it rather than using the
/// root key keeps the root key out of every other derivation. A secret type:
/// zeroized on drop, no `Debug`, `Display`, `Clone`, `Serialize` or bytes
/// getter, and no byte exit even inside this crate: the primitive layer holds
/// the bytes and is the only reader (compile-fail tests in
/// `tests/ui/fail/hedge_key_*.rs`, and a field binding test in the tests of
/// this module).
pub struct HedgeKey(primitive::HedgeKey);

impl ZeroizeOnDrop for HedgeKey {}

/// This file's permission to read the root-key bytes. Its field is private here,
/// so no other module can name a [`RootKeyUse::Hedge`].
pub(super) struct HedgeUse(());

impl HedgeKey {
    /// `HK` of `root_key`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] never in practice (32 bytes is a
    /// valid HKDF length); typed so that nothing panics.
    pub(crate) fn derive(root_key: &RootKey) -> Result<Self, LocalProtectionError> {
        primitive::HedgeKey::derive(root_key.primitive(RootKeyUse::Hedge(HedgeUse(()))))
            .map(Self)
            .map_err(|_| LocalProtectionError::Internal)
    }

    /// The key of the primitive layer, which is the only reader of its bytes:
    /// the hedged derivations take it.
    pub(crate) fn inner(&self) -> &primitive::HedgeKey {
        &self.0
    }

    /// The bytes, for the known-answer tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; 32] {
        self.0.test_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::tests::{counting, kat};
    use crate::test_support::assert_zeroize_on_drop;

    /// ADR 0013 row 4: `HK` matches the OpenSSL row `hedge-key`, and its
    /// `ZeroizeOnDrop` marker is bound to the field type.
    #[test]
    fn the_hedge_key_is_the_registered_derivation_and_zeroizes() {
        const _: fn(HedgeKey) -> primitive::HedgeKey = |HedgeKey(key)| key;
        let root_key = RootKey::from_test_bytes(counting::<32>(0x20));
        let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
        assert_eq!(hedge_key.test_bytes(), &kat::<32>("hedge-key"));
        assert_zeroize_on_drop::<primitive::HedgeKey>();
        assert_zeroize_on_drop::<HedgeKey>();
    }
}
