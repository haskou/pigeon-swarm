// SPDX-License-Identifier: AGPL-3.0-only
//! The account identity key pair (spec §3.1, ADR 0001 sections 2.3 and 2.9).
//!
//! [`IdentityPrivateKey`] is the secret half, derived on demand from the
//! [`crate::seed::Seed`] (or, for the temporary identity of a linking
//! invitation only, drawn once from the OS generator, ADR 0025 §2.1). [`IdentityPublicKey`] is the only way a public
//! identity key enters or leaves the crate, and it exists only in canonical
//! form (ADR 0001 section 2.9).

use zeroize::ZeroizeOnDrop;

use crate::derive;
use crate::error::{CryptoError, IdentityKeyError};
use crate::identity_records::linking_bundle::temporary::LinkingIdentityDraw;
#[cfg(test)]
use crate::keys::PRIVATE_KEY_LEN;
use crate::keys::{CurvePrivateKey, CurvePublicKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::random;
use crate::seed::SEED_LEN;

/// The identity private key, derived on demand from the `Seed` and never persisted.
///
/// Holds the 32 HKDF output bytes (libsignal clamps them when it reads them).
/// Heap storage `Box<Zeroizing<[u8; 32]>>` inside a `CurvePrivateKey`; no `Debug`, `Display`, `Clone`,
/// `PartialEq` or `Serialize` (ADR 0001 section 2.7 rule 4: equality of secrets
/// is never `==`, compare [`IdentityPublicKey`]s instead). libsignal's
/// `PrivateKey` and `IdentityKeyPair` are `Copy` and cannot be wiped, so they
/// only exist for the length of one adapter function (rules 3 and 6).
pub struct IdentityPrivateKey(CurvePrivateKey);

impl ZeroizeOnDrop for IdentityPrivateKey {}

impl IdentityPrivateKey {
    /// HKDF-expands the seed with the identity label straight into the secret block.
    pub(crate) fn derive_from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let mut key = Self(CurvePrivateKey::zeroed());
        derive::expand_label(seed, derive::IDENTITY_LABEL, key.0.fill_in_place())?;
        Ok(key)
    }

    /// A fresh scalar from the OS generator through the aborting draw path, for
    /// the temporary identity of one linking invitation only (ADR 0025 §2.1,
    /// ADR 0013 row 14): never an account key and never derived from a seed.
    /// It takes a [`LinkingIdentityDraw`], which only the `temporary` module of
    /// the linking bundle can make, so the compiler keeps every other module of
    /// the crate from drawing an identity key.
    pub(crate) fn draw_for_linking(_permission: LinkingIdentityDraw) -> Self {
        let mut key = Self(CurvePrivateKey::zeroed());
        random::fill(key.0.fill_in_place());
        key
    }

    /// The public half, validated like any key from outside (ADR 0001 section 2.9
    /// point 3: no unchecked constructor, even for our own keys).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal cannot derive or the derived key
    /// is not canonical; neither happens for an honest scalar.
    pub fn public_key(&self) -> Result<IdentityPublicKey, CryptoError> {
        self.0.public_key().map(IdentityPublicKey)
    }

    /// The curve private key inside, for the adapter and the signers.
    pub(crate) const fn curve_key(&self) -> &CurvePrivateKey {
        &self.0
    }

    /// An independent heap copy for a session that must outlive the caller's
    /// reference. Both blocks are wiped on drop.
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.duplicate())
    }
}

#[cfg(test)]
impl IdentityPrivateKey {
    pub(crate) fn zeroed() -> Self {
        Self(CurvePrivateKey::zeroed())
    }
}

/// A public identity key in canonical form.
///
/// The private field and the single constructor [`IdentityPublicKey::from_serialized`]
/// make a non-canonical value unrepresentable, so [`crate::account::AccountId`]
/// (computed only from this type) cannot alias (ADR 0001 section 2.9). No
/// `Default`, no `From<&[u8]>`. The key is public data: it may be compared with
/// `==`, printed and hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey(CurvePublicKey);

impl IdentityPublicKey {
    /// Reads a serialized identity public key from outside the crate.
    ///
    /// Accepted only if the input is exactly 33 bytes, starts with `0x05`, is
    /// read by libsignal, is canonical (bit 255 clear, `u < p`, prime-order
    /// subgroup) and re-serializes to the same bytes. Checked in that order
    /// (ADR 0001 section 2.9). Every record that names an identity key calls
    /// this before hashing, verifying, storing or comparing it.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`], without any key byte in it.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyError> {
        CurvePublicKey::from_serialized(bytes).map(Self)
    }

    /// The 33-byte serialization: `0x05` followed by the X25519 `u` coordinate.
    #[must_use]
    pub fn serialize(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.serialize()
    }

    /// Wraps a key that is already canonical.
    pub(crate) const fn from_curve_key(key: CurvePublicKey) -> Self {
        Self(key)
    }

    /// The canonical curve key inside.
    pub(crate) const fn curve_key(&self) -> &CurvePublicKey {
        &self.0
    }

    /// Checks an `XEdDSA` signature of this key over `message`; a scalar
    /// `s >= L` is refused first, so a signature has one encoding.
    pub(crate) fn verify_xeddsa(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
        self.0.verify_xeddsa(message, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// The `ZeroizeOnDrop` marker above is hand-written, so this test binds
    /// the field type: if the field stops being a `Secret<[u8; 32]>` (and so
    /// stops being wiped by `Secret`'s zeroizing block) this does not compile.
    #[test]
    fn identity_private_key_is_zeroize_on_drop_heap_storage() {
        const _: fn(IdentityPrivateKey) -> CurvePrivateKey =
            |IdentityPrivateKey(private_key)| private_key;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<IdentityPrivateKey>();
        assert_eq!(PRIVATE_KEY_LEN, 32);
        assert_eq!(size_of::<IdentityPrivateKey>(), size_of::<usize>());
        assert_eq!(
            IdentityPrivateKey::zeroed().0.expose().len(),
            PRIVATE_KEY_LEN
        );
    }

    #[test]
    fn a_duplicated_key_is_equal_in_value_and_separate_in_memory() {
        let mut original = IdentityPrivateKey::zeroed();
        original.0.fill_in_place()[0] = 7;
        let copy = original.duplicate();
        assert_eq!(copy.0.expose(), original.0.expose());
        assert_ne!(copy.0.expose().as_ptr(), original.0.expose().as_ptr());
    }

    #[test]
    fn the_public_half_matches_the_libsignal_pair_of_the_scalar() {
        let mut private = IdentityPrivateKey::zeroed();
        private.0.fill_in_place().fill(0x42);
        let public = private.public_key().expect("public key");
        assert_eq!(
            public.serialize(),
            crate::keys::test_support::libsignal_public_key_of(private.0.expose())
        );
    }
}
