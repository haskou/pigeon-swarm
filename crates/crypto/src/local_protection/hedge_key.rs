// SPDX-License-Identifier: AGPL-3.0-only
//! The client hedge key `HK` of ADR 0013 (section 3.2, row 4), in its own
//! module so card PS-251 can extend it without growing `local_protection`. The
//! one derivation from the root key, so this file makes a `RootKeyUse::Hedge`;
//! its content is held by its reviewed digest in `tests/capability_files.txt`
//! (card PS-863).

use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

use super::RootKey;
use super::key_material::RootKeyUse;
use crate::error::LocalProtectionError;
use crate::random;
use crate::secret::Secret;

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
/// getter (compile-fail tests in `tests/ui/fail/hedge_key_*.rs`, and a field
/// binding test in the tests of this module).
pub struct HedgeKey(Secret<[u8; HEDGE_KEY_LEN]>);

impl ZeroizeOnDrop for HedgeKey {}

/// Length of the hedge key.
const HEDGE_KEY_LEN: usize = 32;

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
    #[expect(
        clippy::disallowed_types,
        reason = "PS-863: this file alone derives from the bytes of a root key"
    )]
    pub(crate) fn derive(root_key: &RootKey) -> Result<Self, LocalProtectionError> {
        let mut hedge_key = Self(Secret::zeroed());
        hkdf::Hkdf::<Sha256>::new(None, root_key.read(RootKeyUse::Hedge(HedgeUse(()))))
            .expand(random::HEDGE_KEY_DOMAIN, hedge_key.0.fill_in_place())
            .map_err(|_| LocalProtectionError::Internal)?;
        Ok(hedge_key)
    }

    /// The bytes, for the hedged derivation only.
    pub(crate) fn expose(&self) -> &[u8; HEDGE_KEY_LEN] {
        self.0.expose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::tests::{counting, kat};

    /// ADR 0013 row 4: `HK` matches the OpenSSL row `hedge-key`, and its
    /// `ZeroizeOnDrop` marker is bound to the field type.
    #[test]
    fn the_hedge_key_is_the_registered_derivation_and_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(HedgeKey) -> Secret<[u8; HEDGE_KEY_LEN]> = |HedgeKey(secret)| secret;
        let root_key = RootKey::from_test_bytes(counting::<32>(0x20));
        let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
        assert_eq!(hedge_key.expose(), &kat::<32>("hedge-key"));
        assert_zeroize_on_drop::<Secret<[u8; HEDGE_KEY_LEN]>>();
        assert_zeroize_on_drop::<HedgeKey>();
        assert_eq!(size_of::<HedgeKey>(), size_of::<usize>());
    }
}
