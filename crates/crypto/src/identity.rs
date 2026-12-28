// SPDX-License-Identifier: AGPL-3.0-only
//! The account identity key pair (spec §3.1, ADR 0001 sections 2.3 and 2.9).
//!
//! [`IdentityPrivateKey`] is the secret half, derived on demand from the
//! [`crate::seed::Seed`] (or, for the temporary identity of a linking
//! invitation only, drawn once from the OS generator, ADR 0025 §2.1). [`IdentityPublicKey`] is the only way a public
//! identity key enters or leaves the crate, and it exists only in canonical
//! form (ADR 0001 section 2.9).

use pigeon_proto::signing_domain::{Identity, SigningDomain};
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, IdentityKeyError, keys_error, public_key_error};
use crate::identity_records::linking_bundle::temporary::LinkingIdentityDraw;
use crate::random::{self, AbortingRng};
use crate::secret::Secret;
use crate::seed::SEED_LEN;
use pigeon_crypto_primitives::seed as derive;
#[cfg(test)]
use pigeon_keys::curve::PRIVATE_KEY_LEN;
use pigeon_keys::curve::{CurvePrivateKey, CurvePublicKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// The identity private key, derived on demand from the `Seed` and never persisted.
///
/// Holds the 32 HKDF output bytes (libsignal clamps them when it reads them).
/// Locked storage `Secret<[u8; 32]>` inside a `CurvePrivateKey`; no `Debug`, `Display`, `Clone`,
/// `PartialEq` or `Serialize` (ADR 0001 section 2.7 rule 4: equality of secrets
/// is never `==`, compare [`IdentityPublicKey`]s instead). libsignal's
/// `PrivateKey` and `IdentityKeyPair` are `Copy` and cannot be wiped, so they
/// only exist for the length of one adapter function (rules 3 and 6).
pub struct IdentityPrivateKey(CurvePrivateKey);

impl ZeroizeOnDrop for IdentityPrivateKey {}

impl IdentityPrivateKey {
    /// HKDF-expands the seed with the identity label straight into the secret block.
    pub(crate) fn derive_from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let scalar = derive::identity_key(seed)
            .map_err(|_| CryptoError::Internal)?
            .into_secret();
        Ok(Self(CurvePrivateKey::new(scalar)))
    }

    /// A fresh scalar from the OS generator through the aborting draw path, for
    /// the temporary identity of one linking invitation only (ADR 0025 §2.1,
    /// ADR 0013 row 14): never an account key and never derived from a seed.
    /// It takes a [`LinkingIdentityDraw`], which only the `temporary` module of
    /// the linking bundle can make, so the compiler keeps every other module of
    /// the crate from drawing an identity key.
    pub(crate) fn draw_for_linking(_permission: LinkingIdentityDraw) -> Self {
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        Self(CurvePrivateKey::new(secret))
    }

    /// The public half, validated like any key from outside (ADR 0001 section 2.9
    /// point 3: no unchecked constructor, even for our own keys).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal cannot derive or the derived key
    /// is not canonical; neither happens for an honest scalar.
    pub fn public_key(&self) -> Result<IdentityPublicKey, CryptoError> {
        self.0
            .public_key()
            .map(IdentityPublicKey)
            .map_err(keys_error)
    }

    /// Signs `domain || fields` with `XEdDSA`. The type of `domain` admits only a
    /// registered domain of the identity key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<Identity>,
        fields: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        self.0
            .sign(&[domain.as_bytes(), fields].concat(), &mut AbortingRng)
            .map_err(keys_error)
    }

    /// The curve private key inside, for the adapter and the prekey signers.
    pub(crate) const fn curve_key(&self) -> &CurvePrivateKey {
        &self.0
    }

    /// An independent locked copy of the scalar, for the identity store of a
    /// session that must outlive the caller's reference. Both blocks are wiped
    /// on drop.
    pub(crate) fn duplicate(&self) -> CurvePrivateKey {
        self.0.duplicate()
    }
}

#[cfg(test)]
impl IdentityPrivateKey {
    /// An all-zero scalar, for the tests of the key's storage.
    pub(crate) fn zeroed() -> Self {
        Self::of_scalar(|_| {})
    }

    /// The scalar `fill` writes into a zeroed block, for tests.
    pub(crate) fn of_scalar(fill: impl FnOnce(&mut [u8; PRIVATE_KEY_LEN])) -> Self {
        let mut secret = Secret::zeroed();
        fill(secret.fill_in_place());
        Self(CurvePrivateKey::new(secret))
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
        CurvePublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(public_key_error)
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
    use crate::test_support::assert_zeroize_on_drop;

    /// The `ZeroizeOnDrop` marker above is hand-written, so this test binds
    /// the field type: if the field stops being a `CurvePrivateKey` (and so
    /// stops being wiped by its `Secret<[u8; 32]>` locked block) this does not
    /// compile.
    #[test]
    fn identity_private_key_is_zeroize_on_drop_locked_block() {
        const _: fn(IdentityPrivateKey) -> CurvePrivateKey =
            |IdentityPrivateKey(private_key)| private_key;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<IdentityPrivateKey>();
        assert_eq!(PRIVATE_KEY_LEN, 32);
        assert_eq!(
            IdentityPrivateKey::zeroed().0.expose().len(),
            PRIVATE_KEY_LEN
        );
    }

    #[test]
    fn a_duplicated_key_is_equal_in_value_and_separate_in_memory() {
        let original = IdentityPrivateKey::of_scalar(|scalar| scalar[0] = 7);
        let copy = original.duplicate();
        assert_eq!(copy.expose(), original.0.expose());
        assert_ne!(copy.expose().as_ptr(), original.0.expose().as_ptr());
    }

    /// libsignal clamps the scalar; the vectors of ADR 0001 section 2.4 record
    /// what it ends up with (the clamp itself is derived from the same table in
    /// `pigeon-crypto-primitives`). Tests may call `serialize` on private
    /// material (ADR 0001 rule 5).
    #[test]
    fn libsignal_clamps_the_okm_to_the_adr_clamped_key() {
        use std::fmt::Write as _;

        for (seed, clamped_key) in [
            (
                "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
                "084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca68974",
            ),
            (
                "zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
                "a0d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "001bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f141",
            ),
        ] {
            let seed = <[u8; SEED_LEN]>::try_from(seed.as_bytes()).expect("64 bytes");
            let okm = derive::identity_key(&seed).expect("derives").into_secret();
            let clamped =
                pigeon_keys::test_support::clamped_scalar(okm.expose()).expect("32 bytes");
            let mut hex = String::new();
            for byte in clamped {
                let _ = write!(hex, "{byte:02x}");
            }
            assert_eq!(hex, clamped_key);
        }
    }

    #[test]
    fn the_public_half_matches_the_libsignal_pair_of_the_scalar() {
        let private = IdentityPrivateKey::of_scalar(|scalar| scalar.fill(0x42));
        let public = private.public_key().expect("public key");
        assert_eq!(
            public.serialize(),
            pigeon_keys::test_support::libsignal_public_key_of(private.0.expose())
                .expect("derives")
        );
    }
}
