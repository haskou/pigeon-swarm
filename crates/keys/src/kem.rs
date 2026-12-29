// SPDX-License-Identifier: AGPL-3.0-only
//! ML-KEM-1024 keys of the key adapter, the KEM of the Kyber prekey (ADR 0012
//! section 4 card PQ-15, ADR 0014 section 2.2).

use libsignal_protocol::kem;
use pigeon_crypto_base::secret::Secret;
use rand09::CryptoRng;
use subtle::ConstantTimeEq as _;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::KeysError;

/// The type byte of an ML-KEM-1024 key: libsignal's `KeyType::MLKEM1024`, the
/// only KEM type the adapter accepts (ADR 0012 section 4 card PQ-15). The
/// directory limit of the same value
/// (`pigeon_proto::directory::limits::ML_KEM_1024_KEY_TYPE`) is tied to it by a
/// compile-time assertion of `pigeon-crypto` (`linking_bundle/bundle.rs`).
pub const ML_KEM_1024_KEY_TYPE: u8 = 0x0A;

/// Serialized ML-KEM-1024 public key: one type byte plus 1568 key bytes.
pub const KEM_PUBLIC_KEY_LEN: usize = 1569;

/// An ML-KEM-1024 public key in the one form the crate accepts: exactly 1569
/// bytes whose first byte is the type byte `0x0A` (ML-KEM-1024 of FIPS 203,
/// libsignal's `KeyType::MLKEM1024`, the only KEM type the crate accepts; ADR
/// 0012 section 4 card PQ-15), whose 1024 packed 12-bit coefficients are all
/// below `q = 3329`, then read by libsignal.
///
/// libsignal (`b2a5c30`, `kem.rs`, `Key::deserialize`) keeps the key bytes as
/// they came and does not reduce the coefficients, so a coefficient in
/// `3329..=4095` is a second encoding of the same key and a fingerprint over
/// the bytes would differ.
/// The coefficient rule is the modulus check of FIPS 203 section 7.2:
/// `ByteEncode_12(ByteDecode_12(t))` must give
/// back `t`, which holds exactly when every decoded 12-bit value is below `q`.
/// It is a decode check on public bytes, not a primitive.
///
/// The type byte is checked here, before libsignal, so it holds whatever
/// libsignal features are compiled in: libsignal always reads type `0x08` (the
/// round-3 `Kyber1024`, the same length), which is refused. The field is
/// private and [`Self::from_serialized`] is the only constructor. No
/// `Default`, `Deref`, `AsRef` or `From<[u8; N]>`. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(Box<[u8; KEM_PUBLIC_KEY_LEN]>);

impl std::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemPublicKey").finish_non_exhaustive()
    }
}

impl KemPublicKey {
    /// Reads a serialized ML-KEM-1024 public key.
    ///
    /// # Errors
    ///
    /// [`KeysError::InvalidBundle`] for any other length or type byte, or if
    /// libsignal cannot read the key.
    pub fn from_serialized(input: &[u8]) -> Result<Self, KeysError> {
        check_form(input)?;
        let key = kem::PublicKey::deserialize(input).map_err(|_| KeysError::InvalidBundle)?;
        // ADR 0001 section 2.9 step 5: the stored bytes are the input bytes, so a
        // libsignal that normalizes on read cannot make them differ silently.
        if key.serialize().as_ref() != input {
            return Err(KeysError::InvalidBundle);
        }
        Self::from_libsignal_key(&key)
    }

    /// Wraps a key that libsignal hands over or generated, through the same
    /// form check as bytes from outside.
    pub(crate) fn from_libsignal_key(key: &kem::PublicKey) -> Result<Self, KeysError> {
        let serialized = key.serialize();
        check_form(&serialized)?;
        let bytes = <[u8; KEM_PUBLIC_KEY_LEN]>::try_from(&*serialized)
            .map_err(|_| KeysError::InvalidBundle)?;
        Ok(Self(Box::new(bytes)))
    }

    /// The key as libsignal's type, for one call inside the adapter.
    pub(crate) fn to_libsignal_key(&self) -> Result<kem::PublicKey, KeysError> {
        kem::PublicKey::deserialize(self.0.as_slice()).map_err(|_| KeysError::InvalidBundle)
    }

    /// The 1569 serialized bytes, borrowed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_KEY_LEN] {
        &self.0
    }
}

/// Length of a serialized ML-KEM-1024 secret key in libsignal (`kem::Key`): one
/// key-type byte and the 3168-byte ML-KEM-1024 decapsulation key (FIPS 203
/// table 3). A test checks it against a freshly generated key.
pub const KEM_SECRET_KEY_LEN: usize = 1 + 3168;

/// Length of the `dk_PKE` part of an ML-KEM-1024 decapsulation key (FIPS 203
/// table 3: 384 bytes for each of the four polynomials).
const DK_PKE_LEN: usize = 384 * 4;
/// Where the embedded encapsulation key starts in the serialized secret key:
/// after the type byte and `dk_PKE`.
const EMBEDDED_PUBLIC_KEY_AT: usize = 1 + DK_PKE_LEN;
/// Length of the ML-KEM-1024 public key without its type byte.
const PUBLIC_KEY_BODY_LEN: usize = KEM_PUBLIC_KEY_LEN - 1;
/// FIPS 203 table 3: `dk` is `dk_PKE ‖ ek ‖ H(ek) ‖ z`, the last two 32 bytes
/// each. Ties the offsets above to the serialized length.
const _: () = assert!(EMBEDDED_PUBLIC_KEY_AT + PUBLIC_KEY_BODY_LEN + 32 + 32 == KEM_SECRET_KEY_LEN);

/// An ML-KEM-1024 secret key in a locked, zeroizing block (a `Secret`).
///
/// The only constructors are [`generate_pair`] and [`Self::from_serialized`],
/// which refuses a key that does not belong to the public key stored beside it.
/// libsignal's `kem::SecretKey` is a plain copy the crate cannot wipe, so it
/// exists only for the length of one adapter function (ADR 0001 section 3). No
/// `Debug`, `Display`, `Clone`, `PartialEq`, `Serialize`, `Default`, `Deref`,
/// `AsRef` or `From<[u8; N]>`.
pub struct KemSecretKey(Secret<[u8; KEM_SECRET_KEY_LEN]>);

impl ZeroizeOnDrop for KemSecretKey {}

impl KemSecretKey {
    /// Reads a serialized secret key, accepted only if it belongs to `public`:
    /// the type byte is ML-KEM-1024, the key
    /// embeds exactly `public` where FIPS 203 algorithm 16 puts `ek`, and a
    /// decapsulation round-trip works. The round-trip encapsulates to `public`
    /// with the caller's generator `rng` (its draw path, ADR 0013) and
    /// decapsulates with the secret key; the two shared secrets must be equal
    /// (compared in constant time). That ties `dk_PKE` and `H(ek)` to `ek`: a
    /// wrong `dk_PKE` decrypts to another message, and a wrong `H(ek)` gives
    /// the decapsulation another `(K, r)` pair, so the re-encryption check
    /// fails and ML-KEM returns its implicit-rejection secret instead. The one
    /// part left unchecked is `z`, the implicit-rejection seed, which
    /// decapsulation reads only for a ciphertext that fails the re-encryption
    /// check: its value cannot be derived from the rest of the key (a
    /// documented limit, pinned by a test). An independent `H(ek)` check would
    /// need SHA3-256, and no ADR fixes a `sha3` crate for this crate.
    ///
    /// The type byte check is shadowed by the round trip at the pinned libsignal:
    /// a key whose type byte alone is edited to `0x08` still embeds `public`
    /// (the embed check compares the bytes after the type byte), and libsignal
    /// refuses to decapsulate a `0x0A` ciphertext with a `0x08` key
    /// (`WrongKEMKeyType`). The check stays as the cheap first refusal and as
    /// defence in depth; the canary `libsignal_refuses_a_cross_type_decapsulation`
    /// fails when libsignal starts to decapsulate across types.
    ///
    /// Returns `None` for any key that does not belong to `public`.
    pub fn from_serialized<R: CryptoRng>(
        bytes: &[u8; KEM_SECRET_KEY_LEN],
        public: &KemPublicKey,
        rng: &mut R,
    ) -> Option<Self> {
        if bytes[0] != ML_KEM_1024_KEY_TYPE {
            return None;
        }
        if !embeds_public_key(bytes, public.as_bytes()) || !decapsulates(bytes, public, rng) {
            return None;
        }
        let mut key = Self::zeroed();
        key.0.fill_in_place().copy_from_slice(bytes);
        Some(key)
    }

    /// An all-zero block, for the in-place fill of a generated key; never a
    /// usable key by itself.
    fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// Read access to the serialized bytes, for sealing under the root key.
    #[must_use]
    pub fn expose(&self) -> &[u8; KEM_SECRET_KEY_LEN] {
        self.0.expose()
    }
}

/// A fresh ML-KEM-1024 pair from `rng`, the caller's draw path (ADR 0013).
///
/// # Errors
///
/// [`KeysError::Internal`] only if libsignal's own output has an unexpected
/// form.
pub fn generate_pair<R: CryptoRng>(rng: &mut R) -> Result<(KemPublicKey, KemSecretKey), KeysError> {
    let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, rng);
    let public =
        KemPublicKey::from_libsignal_key(&pair.public_key).map_err(|_| KeysError::Internal)?;
    let serialized = Zeroizing::new(pair.secret_key.serialize());
    let mut secret = KemSecretKey::zeroed();
    if serialized.len() != KEM_SECRET_KEY_LEN {
        return Err(KeysError::Internal);
    }
    secret.0.fill_in_place().copy_from_slice(&serialized);
    Ok((public, secret))
}

/// Length of an ML-KEM-1024 ciphertext (FIPS 203 table 3), without the type
/// byte that libsignal puts before it.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;

/// Length of an ML-KEM-1024 shared secret (FIPS 203 table 3).
pub const KEM_SHARED_SECRET_LEN: usize = 32;

/// The shared secret of one [`encapsulate`] call in a locked, zeroizing block.
///
/// It leaves only as the answer of [`Self::matches`]: no byte getter, `Debug`,
/// `Display`, `Clone`, `PartialEq`, `Serialize` or `Default`.
pub struct KemSharedSecret(Secret<[u8; KEM_SHARED_SECRET_LEN]>);

impl ZeroizeOnDrop for KemSharedSecret {}

impl KemSharedSecret {
    /// Whether `other` is this secret, compared in constant time; `false` for
    /// any other length.
    #[must_use]
    pub fn matches(&self, other: &[u8]) -> bool {
        self.0.expose().as_slice().ct_eq(other).into()
    }
}

/// Encapsulates to `public` with the caller's generator `rng` (its draw path,
/// ADR 0013) and returns the ciphertext as FIPS 203 writes it (no type byte)
/// and the shared secret.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal refuses the key or its own output has
/// an unexpected form.
pub fn encapsulate<R: CryptoRng>(
    public: &KemPublicKey,
    rng: &mut R,
) -> Result<(Box<[u8; KEM_CIPHERTEXT_LEN]>, KemSharedSecret), KeysError> {
    let key = public.to_libsignal_key().map_err(|_| KeysError::Internal)?;
    let (shared, serialized) = key.encapsulate(rng).map_err(|_| KeysError::Internal)?;
    let shared = Zeroizing::new(shared.into_vec());
    let ciphertext = ciphertext_body(&serialized).ok_or(KeysError::Internal)?;
    if shared.len() != KEM_SHARED_SECRET_LEN {
        return Err(KeysError::Internal);
    }
    let mut secret = KemSharedSecret(Secret::zeroed());
    secret.0.fill_in_place().copy_from_slice(&shared);
    Ok((ciphertext, secret))
}

/// The ciphertext as FIPS 203 writes it, from the form libsignal writes: `None`
/// unless `serialized` is the ML-KEM-1024 type byte and exactly one ciphertext.
fn ciphertext_body(serialized: &[u8]) -> Option<Box<[u8; KEM_CIPHERTEXT_LEN]>> {
    let body = serialized.strip_prefix(&[ML_KEM_1024_KEY_TYPE])?;
    <[u8; KEM_CIPHERTEXT_LEN]>::try_from(body)
        .ok()
        .map(Box::new)
}

/// Whether the secret key embeds exactly the public key (the serialized form
/// with its type byte), compared in constant time.
fn embeds_public_key(
    secret_key: &[u8; KEM_SECRET_KEY_LEN],
    public_key: &[u8; KEM_PUBLIC_KEY_LEN],
) -> bool {
    let embedded =
        secret_key.get(EMBEDDED_PUBLIC_KEY_AT..EMBEDDED_PUBLIC_KEY_AT + PUBLIC_KEY_BODY_LEN);
    embedded.is_some_and(|embedded| bool::from(embedded.ct_eq(&public_key[1..])))
}

/// Whether the secret key decapsulates what is encapsulated to `public`
/// (module documentation of [`KemSecretKey::from_serialized`]; `z` is not
/// covered). The two shared secrets are wiped and compared in constant time.
fn decapsulates<R: CryptoRng>(
    secret_key: &[u8; KEM_SECRET_KEY_LEN],
    public: &KemPublicKey,
    rng: &mut R,
) -> bool {
    let Ok(secret_key) = kem::SecretKey::deserialize(secret_key.as_slice()) else {
        return false;
    };
    let Ok(public) = public.to_libsignal_key() else {
        return false;
    };
    let Ok((encapsulated, ciphertext)) = public.encapsulate(rng) else {
        return false;
    };
    let encapsulated = Zeroizing::new(encapsulated.into_vec());
    let Ok(decapsulated) = secret_key.decapsulate(&ciphertext) else {
        return false;
    };
    let decapsulated = Zeroizing::new(decapsulated.into_vec());
    bool::from(encapsulated.ct_eq(&decapsulated))
}

/// The prime `q` of ML-KEM (FIPS 203 section 8, table 2): `3329`.
const COEFFICIENT_MODULUS: u16 = 3329;
/// Bytes of the packed polynomial vector `t` of an ML-KEM-1024 public key
/// (FIPS 203 table 3: `384 * k` with `k = 4`); the 32-byte seed `rho` follows.
const PACKED_COEFFICIENTS_LEN: usize = 384 * 4;

/// The length, type-byte and coefficient rules, on their own so that a test
/// can show each is refused without libsignal's help.
fn check_form(bytes: &[u8]) -> Result<(), KeysError> {
    if bytes.len() == KEM_PUBLIC_KEY_LEN
        && bytes.first() == Some(&ML_KEM_1024_KEY_TYPE)
        && coefficients_are_reduced(&bytes[1..=PACKED_COEFFICIENTS_LEN])
    {
        Ok(())
    } else {
        Err(KeysError::InvalidBundle)
    }
}

/// Whether every 12-bit coefficient in `packed` (FIPS 203 `ByteDecode_12`: two
/// coefficients in each group of three bytes, the first in the low 12 bits of
/// the little-endian group) is below [`COEFFICIENT_MODULUS`].
fn coefficients_are_reduced(packed: &[u8]) -> bool {
    packed.as_chunks::<3>().0.iter().all(|group| {
        let first = u16::from_le_bytes([group[0], group[1]]) & 0x0FFF;
        let second = u16::from_le_bytes([group[1], group[2]]) >> 4;
        first < COEFFICIENT_MODULUS && second < COEFFICIENT_MODULUS
    })
}

#[cfg(test)]
mod tests {
    use pigeon_crypto_base::test_support::assert_zeroize_on_drop;

    use super::*;
    use crate::software_chip::decapsulated_secret;
    use crate::test_support::{real_kem_public_key_bytes, real_kyber1024_pair_bytes};
    use pigeon_crypto_primitives::random::AbortingRng;

    #[test]
    fn a_real_mlkem_key_is_accepted_and_keeps_its_bytes() {
        let bytes = real_kem_public_key_bytes(&mut AbortingRng);
        assert_eq!(bytes.len(), KEM_PUBLIC_KEY_LEN);
        assert_eq!(bytes[0], ML_KEM_1024_KEY_TYPE);
        let key = KemPublicKey::from_serialized(&bytes).expect("a real key parses");
        assert_eq!(key.as_bytes().as_slice(), bytes.as_slice());
        // The step-5 invariant: libsignal's own re-serialization is the input.
        let reread = key.to_libsignal_key().expect("a stored key reads back");
        assert_eq!(reread.serialize().as_ref(), bytes.as_slice());
    }

    /// ADR 0012 section 4 card PQ-15: only `0x0A` is accepted. The type byte is
    /// refused by our own check, so this does not depend on which KEM types
    /// libsignal reads (it always reads `0x08`, the same length).
    #[test]
    fn every_kem_type_byte_but_mlkem1024_is_refused_before_libsignal_is_asked() {
        let bytes = real_kem_public_key_bytes(&mut AbortingRng);
        for type_byte in (0..=u8::MAX).filter(|byte| *byte != ML_KEM_1024_KEY_TYPE) {
            let mut changed = bytes.clone();
            changed[0] = type_byte;
            assert_eq!(
                check_form(&changed),
                Err(KeysError::InvalidBundle),
                "type byte {type_byte:#04x}"
            );
            assert_eq!(
                KemPublicKey::from_serialized(&changed).err(),
                Some(KeysError::InvalidBundle),
                "type byte {type_byte:#04x}"
            );
        }
    }

    /// Writes the 12-bit `value` as coefficient number `index` of the packed
    /// vector of the serialized key `bytes` (type byte first).
    fn with_coefficient(bytes: &[u8], index: usize, value: u16) -> Vec<u8> {
        let mut changed = bytes.to_vec();
        let at = 1 + (index / 2) * 3;
        if index.is_multiple_of(2) {
            changed[at] = value.to_le_bytes()[0];
            changed[at + 1] = (changed[at + 1] & 0xF0) | (value >> 8).to_le_bytes()[0];
        } else {
            changed[at + 1] = (changed[at + 1] & 0x0F) | ((value & 0x0F) << 4).to_le_bytes()[0];
            changed[at + 2] = (value >> 4).to_le_bytes()[0];
        }
        changed
    }

    /// FIPS 203 section 7.2 modulus check: 3328 is the largest reduced value,
    /// 3329 and above are second encodings. The first, a middle and the last
    /// coefficient, odd and even positions.
    #[test]
    fn a_coefficient_of_3329_or_more_is_refused_and_3328_is_accepted() {
        let bytes = real_kem_public_key_bytes(&mut AbortingRng);
        for index in [0, 1, 2, 511, 512, 1022, 1023] {
            let reduced = with_coefficient(&bytes, index, 3328);
            assert!(
                KemPublicKey::from_serialized(&reduced).is_ok(),
                "3328 at {index}"
            );
            for value in [3329, 3330, 4000, 4095] {
                let alias = with_coefficient(&bytes, index, value);
                assert_eq!(
                    KemPublicKey::from_serialized(&alias).err(),
                    Some(KeysError::InvalidBundle),
                    "{value} at {index}"
                );
            }
        }
    }

    /// The seed `rho` after the coefficients is not a coefficient: any value
    /// is accepted there.
    #[test]
    fn the_seed_after_the_coefficients_is_not_range_checked() {
        let mut bytes = real_kem_public_key_bytes(&mut AbortingRng);
        bytes[KEM_PUBLIC_KEY_LEN - 32..].fill(0xFF);
        assert!(KemPublicKey::from_serialized(&bytes).is_ok());
    }

    #[test]
    fn a_key_of_all_ones_is_refused_before_libsignal_is_asked() {
        let mut bytes = vec![0xFF_u8; KEM_PUBLIC_KEY_LEN];
        bytes[0] = ML_KEM_1024_KEY_TYPE;
        assert_eq!(check_form(&bytes), Err(KeysError::InvalidBundle));
    }

    /// The type half of [`check_form`] alone: a real round-3 `Kyber1024` key
    /// from libsignal's own generator has the right length and reduced
    /// coefficients, so only its type byte `0x08` refuses it, though libsignal
    /// itself reads it.
    #[test]
    fn a_real_kyber1024_key_with_reduced_coefficients_is_refused_before_libsignal_is_asked() {
        let (bytes, _) = real_kyber1024_pair_bytes(&mut AbortingRng);
        assert_eq!(bytes.len(), KEM_PUBLIC_KEY_LEN);
        assert_eq!(bytes[0], 0x08);
        assert!(coefficients_are_reduced(
            &bytes[1..=PACKED_COEFFICIENTS_LEN]
        ));
        assert!(
            kem::PublicKey::deserialize(&bytes).is_ok(),
            "libsignal reads it"
        );
        assert_eq!(check_form(&bytes), Err(KeysError::InvalidBundle));
        assert_eq!(
            KemPublicKey::from_serialized(&bytes).err(),
            Some(KeysError::InvalidBundle)
        );
    }

    /// Own generation (ADR 0012 section 4 card PQ-15): both halves of a
    /// generated pair carry the ML-KEM-1024 type byte.
    #[test]
    fn a_generated_kem_pair_carries_the_mlkem1024_type_byte() {
        let (public, secret) = generate_pair(&mut AbortingRng).expect("pair");
        assert_eq!(public.as_bytes()[0], 0x0A);
        assert_eq!(secret.expose()[0], 0x0A);
    }

    /// The accept constant is the byte libsignal writes for
    /// `KeyType::MLKEM1024`, read from a key libsignal generates, so the same
    /// literal never stands on both sides.
    #[test]
    fn the_mlkem_key_type_byte_equals_libsignal_mlkem1024() {
        let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut AbortingRng);
        assert_eq!(pair.public_key.serialize()[0], ML_KEM_1024_KEY_TYPE);
        assert_eq!(pair.secret_key.serialize()[0], ML_KEM_1024_KEY_TYPE);
    }

    #[test]
    fn a_trailing_byte_and_a_short_key_are_refused() {
        let bytes = real_kem_public_key_bytes(&mut AbortingRng);
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(KemPublicKey::from_serialized(&longer).is_err());
        assert!(KemPublicKey::from_serialized(&bytes[..KEM_PUBLIC_KEY_LEN - 1]).is_err());
        assert!(KemPublicKey::from_serialized(&[]).is_err());
    }

    #[test]
    fn a_public_kem_key_prints_its_type_and_no_bytes() {
        let (public, _) = pair();
        assert_eq!(format!("{public:?}"), "KemPublicKey { .. }");
    }

    fn pair() -> (KemPublicKey, KemSecretKey) {
        generate_pair(&mut AbortingRng).expect("pair")
    }

    fn secret_bytes(secret: &KemSecretKey) -> [u8; KEM_SECRET_KEY_LEN] {
        *secret.expose()
    }

    #[test]
    fn the_mlkem_secret_key_length_matches_libsignal() {
        let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut AbortingRng);
        assert_eq!(pair.secret_key.serialize().len(), KEM_SECRET_KEY_LEN);
    }

    /// Pins the offsets against libsignal at `b2a5c30`: the serialized secret
    /// key embeds the serialized public key (without its type byte) where the
    /// FIPS 203 layout says it does, for freshly generated keys.
    #[test]
    fn the_mlkem_secret_key_embeds_the_public_key_where_fips_203_puts_it() {
        for _ in 0..3 {
            let (public, secret) = pair();
            assert_eq!(
                &secret.expose()
                    [EMBEDDED_PUBLIC_KEY_AT..EMBEDDED_PUBLIC_KEY_AT + PUBLIC_KEY_BODY_LEN],
                &public.as_bytes()[1..]
            );
        }
    }

    #[test]
    fn a_kyber_secret_key_embeds_its_own_public_key_and_no_other() {
        let (public, secret) = pair();
        let (other, _) = pair();
        assert!(embeds_public_key(secret.expose(), public.as_bytes()));
        assert!(!embeds_public_key(secret.expose(), other.as_bytes()));
    }

    #[test]
    fn a_secret_key_is_accepted_only_beside_its_own_public_key() {
        let (public, secret) = pair();
        let (other, _) = pair();
        assert!(
            KemSecretKey::from_serialized(secret.expose(), &public, &mut AbortingRng).is_some()
        );
        assert!(KemSecretKey::from_serialized(secret.expose(), &other, &mut AbortingRng).is_none());
    }

    #[test]
    fn a_kyber_secret_key_decapsulates_what_is_encapsulated_to_its_public_key() {
        let (public, secret) = pair();
        let (_, other_secret) = pair();
        assert!(decapsulates(secret.expose(), &public, &mut AbortingRng));
        assert!(!decapsulates(
            other_secret.expose(),
            &public,
            &mut AbortingRng
        ));
    }

    /// The round-3 `Kyber1024` type byte on an otherwise unchanged secret key:
    /// the embed check alone would pass it (it compares the bytes after the
    /// type byte), and libsignal reads it as a `Kyber1024` key.
    #[test]
    fn a_secret_key_with_the_kyber1024_type_byte_is_refused() {
        let (public, secret) = pair();
        let mut edited = secret_bytes(&secret);
        edited[0] = 0x08;
        assert!(embeds_public_key(&edited, public.as_bytes()));
        assert!(kem::SecretKey::deserialize(&edited).is_ok());
        assert!(KemSecretKey::from_serialized(&edited, &public, &mut AbortingRng).is_none());
    }

    /// The decapsulation key is `dk_PKE (1536) ‖ ek (1568) ‖ H(ek) (32) ‖ z (32)`
    /// after one type byte. A changed byte of `dk_PKE` (first, middle, last) or
    /// of `H(ek)` makes the round-trip fail, though `ek` is untouched.
    #[test]
    fn a_changed_dk_pke_or_ek_hash_byte_breaks_the_decapsulation() {
        let (public, secret) = pair();
        let canonical = secret_bytes(&secret);
        let hash_at = EMBEDDED_PUBLIC_KEY_AT + PUBLIC_KEY_BODY_LEN;
        for (name, at) in [
            ("first dk_PKE byte", 1),
            ("middle dk_PKE byte", 1 + DK_PKE_LEN / 2),
            ("last dk_PKE byte", DK_PKE_LEN),
            ("first H(ek) byte", hash_at),
            ("last H(ek) byte", hash_at + 31),
        ] {
            assert!(
                decapsulates(&canonical, &public, &mut AbortingRng),
                "control for {name}"
            );
            let mut edited = canonical;
            edited[at] ^= 1;
            assert!(
                kem::SecretKey::deserialize(&edited).is_ok(),
                "{name}: still a well-formed key"
            );
            assert!(!decapsulates(&edited, &public, &mut AbortingRng), "{name}");
            assert!(
                KemSecretKey::from_serialized(&edited, &public, &mut AbortingRng).is_none(),
                "{name}"
            );
        }
    }

    /// Documented limit: `z` is read only for a ciphertext that fails the
    /// re-encryption check, so the round-trip with a valid ciphertext cannot
    /// see a change in it. If this starts to fail, the limit is gone: update
    /// the documentation of [`KemSecretKey::from_serialized`].
    #[test]
    fn a_changed_kyber_rejection_seed_is_not_detected_a_documented_limit() {
        let (public, secret) = pair();
        let mut edited = secret_bytes(&secret);
        edited[KEM_SECRET_KEY_LEN - 1] ^= 1;
        assert!(decapsulates(&edited, &public, &mut AbortingRng));
    }

    /// As the one-time test of `prekeys::secrets`: the secret key lives in a
    /// wiped locked block. The marker is hand-written, so this binds the field
    /// type.
    #[test]
    fn a_kem_secret_key_is_zeroize_on_drop_locked_block() {
        const _: fn(KemSecretKey) -> Secret<[u8; KEM_SECRET_KEY_LEN]> =
            |KemSecretKey(secret)| secret;
        assert_zeroize_on_drop::<KemSecretKey>();
    }

    /// The secret both sides hold: what [`encapsulate`] keeps is what the secret
    /// key gets back, and no other value (one flipped bit at either end, a byte
    /// less, a byte more, nothing) is taken for it.
    #[test]
    fn an_encapsulated_secret_matches_only_what_the_secret_key_decapsulates() {
        let (public, secret) = pair();
        let (ciphertext, shared) =
            encapsulate(&public, &mut AbortingRng).expect("encapsulates to a real key");
        let decapsulated = decapsulated_secret(secret.expose(), ciphertext.as_slice())
            .expect("libsignal decapsulates");
        assert_eq!(decapsulated.len(), KEM_SHARED_SECRET_LEN);
        assert!(shared.matches(&decapsulated));
        for at in [0, KEM_SHARED_SECRET_LEN - 1] {
            let mut changed = decapsulated.to_vec();
            changed[at] ^= 1;
            assert!(!shared.matches(&changed), "byte {at}");
        }
        assert!(!shared.matches(&decapsulated[..KEM_SHARED_SECRET_LEN - 1]));
        assert!(!shared.matches(&[decapsulated.as_slice(), &[0]].concat()));
        assert!(!shared.matches(&[]));
    }

    /// Another type byte, a byte less or a byte more is no ML-KEM-1024
    /// ciphertext, whatever libsignal hands over.
    #[test]
    fn a_ciphertext_of_another_type_or_length_is_refused() {
        let mut serialized = vec![7; 1569];
        serialized[0] = 0x0A;
        let body = ciphertext_body(&serialized).expect("the form libsignal writes");
        assert_eq!(body.as_slice(), [7; 1568]);
        assert!(ciphertext_body(&serialized[..1568]).is_none());
        assert!(ciphertext_body(&[serialized.as_slice(), &[7]].concat()).is_none());
        serialized[0] = 0x08;
        assert!(ciphertext_body(&serialized).is_none());
    }

    /// Two calls draw two messages: neither the ciphertext nor the secret
    /// repeats for one key.
    #[test]
    fn two_encapsulations_to_one_key_share_nothing() {
        let (public, secret) = pair();
        let (first, first_shared) = encapsulate(&public, &mut AbortingRng).expect("first");
        let (second, second_shared) = encapsulate(&public, &mut AbortingRng).expect("second");
        assert_ne!(first, second);
        let of_second = decapsulated_secret(secret.expose(), second.as_slice()).expect("libsignal");
        assert!(second_shared.matches(&of_second));
        assert!(!first_shared.matches(&of_second));
    }

    /// The marker is hand-written, so this binds the field type.
    #[test]
    fn a_kem_shared_secret_is_a_zeroize_on_drop_locked_block() {
        const _: fn(KemSharedSecret) -> Secret<[u8; KEM_SHARED_SECRET_LEN]> =
            |KemSharedSecret(secret)| secret;
        assert_zeroize_on_drop::<KemSharedSecret>();
    }
}
