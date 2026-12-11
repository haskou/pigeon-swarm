// SPDX-License-Identifier: AGPL-3.0-only
//! Curve25519 keys of the key adapter (ADR 0001 section 2.9).
//!
//! libsignal's `PublicKey::deserialize` accepts trailing bytes, ignores bit 255
//! and does not require `u < p`, so one curve point has several encodings that
//! verify the same signatures but hash to different identifiers. Every public
//! key that comes from outside is therefore validated by [`CurvePublicKey`]
//! before anything else is done with it, and non-canonical encodings are
//! rejected, never normalized (a rejected value cannot be signed or stored
//! under two names).

use libsignal_protocol::{KeyPair, PrivateKey, PublicKey};
use pigeon_crypto_base::secret::Secret;
use rand09::CryptoRng;
use subtle::ConstantTimeEq as _;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{KeysError, PublicKeyError};

/// Serialized length of a curve public key: type byte plus 32-byte X25519 `u`.
pub const PUBLIC_KEY_LEN: usize = 33;

/// The libsignal type byte of a Curve25519 key.
const CURVE_KEY_TYPE: u8 = 0x05;

/// A Curve25519 public key in canonical form (ADR 0001 section 2.9): 33 bytes,
/// type byte `0x05`, bit 255 clear, `u < p`, prime-order subgroup, and equal to
/// its own re-serialization.
///
/// The field is private to this module and the constructors are
/// [`Self::from_serialized`] and the crate-private `from_libsignal_key`, which both end in
/// the same check, so a value of this type cannot hold a non-canonical
/// encoding. There is no `Default`, no `Deref`, no `AsRef` and no
/// `From<[u8; 33]>`. The key is public data: it may be compared, printed and
/// hashed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CurvePublicKey([u8; PUBLIC_KEY_LEN]);

impl std::fmt::Debug for CurvePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

impl CurvePublicKey {
    /// Checks `input` in the order of ADR 0001 section 2.9 and wraps the exact
    /// bytes on success.
    ///
    /// 1. exactly 33 bytes;
    /// 2. first byte `0x05` (checked here, so a key type added to libsignal
    ///    later is not accepted without an ADR change);
    /// 3. libsignal can read it;
    /// 4. `PublicKey::is_canonical` (bit 255 clear, `u < p`, prime-order
    ///    subgroup);
    /// 5. re-serialization gives back the input.
    ///
    /// # Errors
    ///
    /// The first failing check as a [`PublicKeyError`]; it carries no key
    /// bytes.
    pub fn from_serialized(input: &[u8]) -> Result<Self, PublicKeyError> {
        let bytes =
            <[u8; PUBLIC_KEY_LEN]>::try_from(input).map_err(|_| PublicKeyError::BadLength)?;
        if bytes[0] != CURVE_KEY_TYPE {
            return Err(PublicKeyError::BadType);
        }
        #[cfg(feature = "work-count")]
        pigeon_crypto_base::work_count::record_canonical_key_check();
        let key = PublicKey::deserialize(&bytes).map_err(|_| PublicKeyError::NotACurvePoint)?;
        if !key.is_canonical() {
            return Err(PublicKeyError::NotCanonical);
        }
        if key.serialize().as_ref() != bytes.as_slice() {
            return Err(PublicKeyError::NotCanonical);
        }
        Ok(Self(bytes))
    }

    /// Validates a key that libsignal hands over (a remote identity key in a
    /// store callback, ADR 0001 section 2.9 point 4) by serializing it and
    /// running the same check as bytes from the network.
    pub(crate) fn from_libsignal_key(key: &PublicKey) -> Result<Self, PublicKeyError> {
        Self::from_serialized(&key.serialize())
    }

    /// Reads the validated bytes back as libsignal's key, for one call inside
    /// the adapter.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError::NotACurvePoint`] if libsignal refuses the bytes,
    /// which cannot happen for a value of this type.
    pub(crate) fn to_libsignal_key(self) -> Result<PublicKey, PublicKeyError> {
        PublicKey::deserialize(&self.0).map_err(|_| PublicKeyError::NotACurvePoint)
    }

    /// The 33-byte serialization: `0x05` followed by the X25519 `u`.
    #[must_use]
    pub const fn serialize(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0
    }

    /// The 33 bytes, borrowed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Verifies an `XEdDSA` signature of this key: the scalar check `s < L`
    /// first, then libsignal. The one place a classical signature is verified.
    #[must_use]
    pub fn verify_xeddsa(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
        signature_scalar_is_canonical(signature) && {
            #[cfg(feature = "work-count")]
            pigeon_crypto_base::work_count::record_classical_signature_check();
            self.to_libsignal_key()
                .is_ok_and(|key| key.verify_signature(message, signature))
        }
    }
}

/// Length of a Curve25519 private scalar: 32 bytes, clamped by libsignal when
/// it reads them.
pub const PRIVATE_KEY_LEN: usize = 32;

/// A Curve25519 private key: the 32-byte scalar in zeroizing heap storage.
///
/// The field is private, so the type is the only way the scalar is held;
/// libsignal's own `PrivateKey` and `KeyPair` are `Copy` and cannot be wiped,
/// so they exist only for the length of one adapter function (ADR 0001
/// section 2.7 rules 3 and 6). No `Debug`, `Display`, `Clone`, `PartialEq`,
/// `Serialize`, `Default`, `Deref`, `AsRef` or `From<[u8; 32]>`: equality of
/// secrets is never `==`, compare public keys instead.
pub struct CurvePrivateKey(Secret<[u8; PRIVATE_KEY_LEN]>);

impl ZeroizeOnDrop for CurvePrivateKey {}

impl CurvePrivateKey {
    /// The scalar of `secret`, taken by value: the caller fills a zeroizing
    /// block in place (a derivation, a draw, the unwrap of a sealed key) and
    /// hands the block over, so no copy of the key bytes stays with it.
    #[must_use]
    pub fn new(secret: Secret<[u8; PRIVATE_KEY_LEN]>) -> Self {
        Self(secret)
    }

    /// Read access to the 32 bytes, for sealing under the root key.
    #[must_use]
    pub fn expose(&self) -> &[u8; PRIVATE_KEY_LEN] {
        self.0.expose()
    }

    /// A scalar copied from `bytes` into a new zeroizing block.
    fn copied_from(bytes: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let mut secret = Secret::zeroed();
        secret.fill_in_place().copy_from_slice(bytes);
        Self(secret)
    }

    /// Reads a serialized private key stored beside `public`: accepted only in
    /// the clamped form libsignal serializes (another bit pattern is a second
    /// encoding of the same key) and only when it derives `public`, so a pair
    /// that does not belong together is refused. Returns `None` otherwise.
    #[must_use]
    pub fn from_clamped_for(
        secret: Secret<[u8; PRIVATE_KEY_LEN]>,
        public: &CurvePublicKey,
    ) -> Option<Self> {
        let bytes = secret.expose();
        let clamped = bytes[0].trailing_zeros() >= 3 && bytes[PRIVATE_KEY_LEN - 1] >> 6 == 0b01;
        let key = Self(secret);
        (clamped && key.derives(public)).then_some(key)
    }

    /// A second block with the same 32 bytes, filled in place.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::copied_from(self.expose())
    }

    /// The canonical public half.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal cannot derive or the derived key
    /// is not canonical; neither happens for an honest scalar.
    pub fn public_key(&self) -> Result<CurvePublicKey, KeysError> {
        let public = self
            .to_libsignal_key()?
            .public_key()
            .map_err(|_| KeysError::Internal)?;
        CurvePublicKey::from_libsignal_key(&public).map_err(|_| KeysError::Internal)
    }

    /// An `XEdDSA` signature over `message`, randomized from `rng`, the
    /// caller's draw path. The caller has already put the signing domain in
    /// `message`.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal refuses to sign.
    pub fn sign<R: CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<[u8; SIGNATURE_LEN], KeysError> {
        let signature = self
            .to_libsignal_key()?
            .calculate_signature(message, rng)
            .map_err(|_| KeysError::Internal)?;
        <[u8; SIGNATURE_LEN]>::try_from(&*signature).map_err(|_| KeysError::Internal)
    }

    /// Whether this private key derives `public`, compared in constant time.
    /// libsignal's own `KeyPair::from_public_and_private` pairs any two valid
    /// encodings.
    #[must_use]
    pub fn derives(&self, public: &CurvePublicKey) -> bool {
        self.public_key()
            .is_ok_and(|derived| bool::from(derived.as_bytes().ct_eq(public.as_bytes())))
    }

    /// libsignal's view of the scalar (clamped on read), for one call inside
    /// the adapter.
    pub(crate) fn to_libsignal_key(&self) -> Result<PrivateKey, KeysError> {
        PrivateKey::deserialize(self.0.expose()).map_err(|_| KeysError::Internal)
    }
}

/// A fresh Curve25519 pair from `rng`, the caller's draw path (ADR 0013).
/// The private half goes into a wiped block at once; libsignal's `KeyPair` is
/// a `Copy` value the crate cannot wipe (ADR 0001 section 3).
///
/// # Errors
///
/// [`KeysError::Internal`] only if libsignal's own output is not canonical.
pub fn generate_pair<R: CryptoRng>(
    rng: &mut R,
) -> Result<(CurvePublicKey, CurvePrivateKey), KeysError> {
    let pair = KeyPair::generate(rng);
    let public =
        CurvePublicKey::from_libsignal_key(&pair.public_key).map_err(|_| KeysError::Internal)?;
    let serialized = Zeroizing::new(pair.private_key.serialize());
    let bytes = <&[u8; PRIVATE_KEY_LEN]>::try_from(serialized.as_slice())
        .map_err(|_| KeysError::Internal)?;
    Ok((public, CurvePrivateKey::copied_from(bytes)))
}

/// Length of an `XEdDSA` signature: `R` (32 bytes) then `s` (32 bytes, the
/// top bit of its last byte carrying the sign of the Edwards key).
pub const SIGNATURE_LEN: usize = 64;

/// The order `L` of the Ed25519 prime-order group, `2^252 +
/// 27742317777372353535851937790883648493` (RFC 8032 section 5.1),
/// little-endian.
pub(crate) const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Whether the scalar `s` of an `XEdDSA` signature is canonical, `s < L`.
///
/// libsignal (`b2a5c30`, `rust/core/src/curve/curve25519.rs`,
/// `verify_signature`) refuses only `s >= 2^253` and then reduces `s` modulo
/// `L`, so `s` and `s + L` both verify: one signature would have two
/// encodings. Every Pigeon verifier of an
/// `XEdDSA` signature checks this first. A range check on public bytes, not a primitive.
#[must_use]
pub fn signature_scalar_is_canonical(signature: &[u8; SIGNATURE_LEN]) -> bool {
    let mut scalar = [0_u8; 32];
    scalar.copy_from_slice(&signature[32..]);
    scalar[31] &= 0b0111_1111; // the sign bit is not part of `s`
    // Compare as little-endian numbers, most significant byte first; `s == L`
    // is not below `L`.
    scalar.iter().rev().lt(GROUP_ORDER_LE.iter().rev())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::test_rng;
    use crate::test_support::with_group_order_added;

    fn real_curve_public_key() -> CurvePublicKey {
        generate_pair(&mut test_rng()).expect("pair").0
    }

    fn signature_with_scalar(scalar: [u8; 32]) -> [u8; SIGNATURE_LEN] {
        let mut signature = [0x11_u8; SIGNATURE_LEN];
        signature[32..].copy_from_slice(&scalar);
        signature
    }

    #[test]
    fn a_scalar_below_the_group_order_is_canonical_and_l_or_above_is_not() {
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        let mut above = GROUP_ORDER_LE;
        above[0] += 1;
        assert!(signature_scalar_is_canonical(&signature_with_scalar(below)));
        assert!(signature_scalar_is_canonical(&signature_with_scalar(
            [0; 32]
        )));
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(
            GROUP_ORDER_LE
        )));
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(
            above
        )));
        let mut top = [0_u8; 32];
        top[31] = 0x1f;
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(top)));
    }

    #[test]
    fn the_sign_bit_is_not_part_of_the_scalar() {
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        below[31] |= 0b1000_0000;
        assert!(signature_scalar_is_canonical(&signature_with_scalar(below)));
    }

    #[test]
    fn adding_the_group_order_makes_a_canonical_scalar_non_canonical() {
        let signature = signature_with_scalar([0x01; 32].map(|byte| byte & 0x0f));
        assert!(signature_scalar_is_canonical(&signature));
        let malleated = with_group_order_added(&signature).expect("s < L");
        assert!(!signature_scalar_is_canonical(&malleated));
    }

    #[test]
    fn a_real_key_is_accepted_and_serializes_to_its_input() {
        let key = real_curve_public_key();
        let bytes = key.serialize();
        let again = CurvePublicKey::from_serialized(&bytes).expect("canonical");
        assert_eq!(again, key);
        assert_eq!(again.serialize(), bytes);
        assert_eq!(again.as_bytes(), &bytes);
    }

    #[test]
    fn a_trailing_byte_is_refused_as_a_wrong_length() {
        let mut bytes = real_curve_public_key().serialize().to_vec();
        bytes.push(0);
        assert_eq!(
            CurvePublicKey::from_serialized(&bytes),
            Err(PublicKeyError::BadLength)
        );
    }

    #[test]
    fn every_length_but_33_is_refused() {
        let bytes = real_curve_public_key().serialize();
        for length in (0..=40).filter(|length| *length != PUBLIC_KEY_LEN) {
            let mut input = bytes.to_vec();
            input.resize(length, 0);
            assert_eq!(
                CurvePublicKey::from_serialized(&input),
                Err(PublicKeyError::BadLength),
                "length {length}"
            );
        }
    }

    #[test]
    fn every_type_byte_but_05_is_refused() {
        let bytes = real_curve_public_key().serialize();
        for type_byte in (0..=u8::MAX).filter(|byte| *byte != CURVE_KEY_TYPE) {
            let mut input = bytes;
            input[0] = type_byte;
            assert_eq!(
                CurvePublicKey::from_serialized(&input),
                Err(PublicKeyError::BadType),
                "type byte {type_byte:#04x}"
            );
        }
    }

    #[test]
    fn bit_255_set_is_refused_as_a_second_encoding() {
        let mut bytes = real_curve_public_key().serialize();
        bytes[32] |= 0b1000_0000;
        assert!(CurvePublicKey::from_serialized(&bytes).is_err());
    }

    /// `u = 9` (the X25519 base point) and its alias `u + p = 2^255 - 10`: the
    /// same point with a second encoding, which libsignal's parser alone reads.
    #[test]
    fn a_u_coordinate_of_p_or_more_is_refused_while_the_reduced_one_is_accepted() {
        let mut reduced = [0_u8; PUBLIC_KEY_LEN];
        reduced[0] = CURVE_KEY_TYPE;
        reduced[1] = 9;
        assert!(CurvePublicKey::from_serialized(&reduced).is_ok());
        let mut alias = [0xff_u8; PUBLIC_KEY_LEN];
        alias[0] = CURVE_KEY_TYPE;
        alias[1] = 0xf7;
        alias[32] = 0x7f;
        assert_eq!(
            CurvePublicKey::from_serialized(&alias),
            Err(PublicKeyError::NotCanonical)
        );
    }

    #[test]
    fn a_private_key_derives_its_own_public_key_and_no_other() {
        let (public, private) = generate_pair(&mut test_rng()).expect("pair");
        let (other, _) = generate_pair(&mut test_rng()).expect("pair");
        assert_eq!(private.public_key().expect("public"), public);
        assert!(private.derives(&public));
        assert!(!private.derives(&other));
    }

    #[test]
    fn a_valid_signature_verifies_and_the_second_encoding_of_its_scalar_does_not() {
        let (public, private) = generate_pair(&mut test_rng()).expect("pair");
        let signature = private.sign(b"message", &mut test_rng()).expect("signs");
        assert!(public.verify_xeddsa(b"message", &signature));
        assert!(!public.verify_xeddsa(b"other", &signature));
        let malleated = with_group_order_added(&signature).expect("s < L");
        assert!(!public.verify_xeddsa(b"message", &malleated));
    }

    /// The `ZeroizeOnDrop` marker is hand-written, so this binds the field type:
    /// if the field stops being a `Secret<[u8; 32]>` (the zeroizing heap block)
    /// this does not compile.
    #[test]
    fn a_curve_private_key_is_zeroize_on_drop_heap_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(CurvePrivateKey) -> Secret<[u8; PRIVATE_KEY_LEN]> =
            |CurvePrivateKey(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; PRIVATE_KEY_LEN]>>();
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_eq!(size_of::<CurvePrivateKey>(), size_of::<usize>());
    }

    #[test]
    fn a_public_key_prints_its_bytes() {
        let key = real_curve_public_key();
        assert_eq!(format!("{key:?}"), format!("{:?}", key.as_bytes()));
    }

    #[test]
    fn a_stored_private_key_is_read_back_only_clamped_and_only_beside_its_public_key() {
        let mut rng = test_rng();
        let (public, private) = generate_pair(&mut rng).expect("pair");
        let (other, _) = generate_pair(&mut rng).expect("pair");
        let stored = *private.expose();
        let read = |bytes: &[u8; PRIVATE_KEY_LEN], public: &CurvePublicKey| {
            CurvePrivateKey::from_clamped_for(CurvePrivateKey::copied_from(bytes).0, public)
        };
        let back = read(&stored, &public).expect("the stored pair reads back");
        assert_eq!(back.expose(), &stored);
        assert!(read(&stored, &other).is_none(), "another public key");
        // Each bit libsignal clamps, set the other way: the same key under a
        // second encoding, which derives the same public key.
        for (index, flip) in [
            (0, 0b0000_0001),
            (0, 0b0000_0100),
            (31, 0b1000_0000),
            (31, 0b0100_0000),
        ] {
            let mut unclamped = stored;
            unclamped[index] ^= flip;
            assert!(
                read(&unclamped, &public).is_none(),
                "byte {index} bit {flip:#b}"
            );
        }
    }

    #[test]
    fn a_duplicate_has_the_same_bytes_in_another_block() {
        let (_, private) = generate_pair(&mut test_rng()).expect("pair");
        let copy = private.duplicate();
        assert_eq!(copy.expose(), private.expose());
        assert_ne!(copy.expose().as_ptr(), private.expose().as_ptr());
    }
}
