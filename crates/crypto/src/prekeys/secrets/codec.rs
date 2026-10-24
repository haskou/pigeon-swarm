// SPDX-License-Identifier: AGPL-3.0-only
//! The byte form of the three private prekey holders, for sealing under the
//! root key (`crate::local_protection::prekey_wrap`, card PS-420).
//!
//! ```text
//! one-time prekey  = id (4, BE) ‖ public key (33) ‖ private key (32)                        69 bytes
//! signed prekey    = id (4, BE) ‖ created (8, BE ms) ‖ public key (33) ‖ signature (64)
//!                    ‖ private key (32)                                                     141 bytes
//! Kyber prekey     = id (4, BE) ‖ created (8, BE ms) ‖ public key (1569) ‖ signature (64)
//!                    ‖ secret key (3169)                                                    4814 bytes
//! ```
//!
//! Every field has a fixed length, so there is exactly one encoding of a
//! value and nothing is parsed past a fixed size. The decoder refuses what
//! the encoder never writes: an id outside `1..=MAX_PREKEY_ID` (ADR 0014
//! section 2.6 rule 4), a Curve25519 public key that is not canonical (bit 255
//! set or a value of p or more; `bundle_wire::curve_public_key`, ADR 0001
//! section 2.9), a Kyber public key whose type byte is not the ADR 0012 V8
//! allow-list (`bundle_wire::kyber_public_key`), a Curve25519 private key that
//! is not clamped (libsignal serializes it clamped, so another bit pattern is
//! a second encoding of the same key), and a Kyber secret key whose type byte
//! is not Kyber1024. It also refuses a pair that does not belong together
//! (PS-425): libsignal's `KeyPair::from_public_and_private` checks nothing, so
//! each Curve25519 private key must derive the public key stored beside it, and
//! the Kyber public key stored beside the secret key must equal the one the
//! secret key embeds (the ML-KEM-1024 decapsulation key of FIPS 203 algorithm
//! 16 is `dk_PKE (1536) ‖ ek (1568) ‖ H(ek) (32) ‖ z (32)`; libsignal at
//! `b2a5c30` stores it after its one type byte). The Kyber secret key is
//! checked twice (PS-426): its embedded `ek` must equal the stored public key,
//! and a decapsulation round-trip must work: the decoder encapsulates to the
//! stored public key with the crate's own generator (`AbortingRng`, ADR 0013)
//! and decapsulates with the secret key, and the two shared secrets must be
//! equal (compared in constant time). That ties `dk_PKE` and `H(ek)` to `ek`:
//! a wrong `dk_PKE` decrypts to another message, and a wrong `H(ek)` gives the
//! decapsulation another `(K, r)` pair, so the re-encryption check fails and
//! ML-KEM returns its implicit-rejection secret instead of the shared one. The
//! one part left unchecked is `z`, the implicit-rejection seed, which
//! decapsulation reads only for a ciphertext that fails the re-encryption
//! check: no valid ciphertext reaches it, and its value cannot be derived from
//! the rest of the key, so a corrupted `z` is a documented limit (pinned by
//! `a_changed_kyber_rejection_seed_is_not_detected_a_documented_limit`). An
//! independent `H(ek)` check would need SHA3-256, and no ADR fixes a `sha3`
//! crate for this crate (ADR 0012 names `libcrux-sha3` for another purpose
//! only), so none is made. The `SecretKey` that libsignal builds for the
//! round-trip is a plain copy the crate cannot wipe, as the `PrivateKey` at
//! `derives_public_key` and the records at accept (ADR 0001 section 3). The
//! decoder runs on bytes that already passed the AES-GCM tag, so these checks
//! are the canonical-form rule of the handbook, not a defence against a forger.
//!
//! The encoders append to a [`Zeroizing`] buffer the caller reserved at full
//! size, so nothing is copied by a reallocation; the decoders copy each private
//! key into its wiped block at once.

use libsignal_protocol::{
    KyberPreKeyId, PreKeyId, PrivateKey, PublicKey, SignedPreKeyId, Timestamp, kem,
};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{
    KYBER_SERIALIZED_SECRET_KEY_LEN, KyberPrekeySecret, ONE_TIME_PRIVATE_KEY_LEN,
    OneTimePrekeySecret, SIGNATURE_LEN, SIGNED_PRIVATE_KEY_LEN, Secret, SignedPrekeySecret,
    wiped_copy,
};
use crate::{bundle_wire, prekeys::MAX_PREKEY_ID, random::AbortingRng};

/// Length of a prekey id.
const ID_LEN: usize = 4;
/// Length of a creation time (milliseconds since the epoch).
const CREATED_LEN: usize = 8;
/// A canonical Curve25519 public key (type byte `0x05` and 32 bytes).
const CURVE_PUBLIC_KEY_LEN: usize = 33;
/// A serialized Kyber1024 public key (type byte `0x08` and 1568 bytes; ADR 0014
/// section 2.2).
const KYBER_PUBLIC_KEY_LEN: usize = 1569;
/// Length of the `dk_PKE` part of an ML-KEM-1024 decapsulation key (FIPS 203
/// table 3: 384 bytes for each of the four polynomials).
const KYBER_DK_PKE_LEN: usize = 384 * 4;
/// Where the embedded encapsulation key starts in the serialized Kyber secret
/// key: after the type byte and `dk_PKE`.
const KYBER_EMBEDDED_PUBLIC_KEY_AT: usize = 1 + KYBER_DK_PKE_LEN;
/// Length of the Kyber1024 public key without its type byte.
const KYBER_PUBLIC_KEY_BODY_LEN: usize = KYBER_PUBLIC_KEY_LEN - 1;
/// FIPS 203 table 3: `dk` is `dk_PKE ‖ ek ‖ H(ek) ‖ z`, the last two 32 bytes
/// each. Ties the offsets above to the serialized length.
const _: () = assert!(
    KYBER_EMBEDDED_PUBLIC_KEY_AT + KYBER_PUBLIC_KEY_BODY_LEN + 32 + 32
        == KYBER_SERIALIZED_SECRET_KEY_LEN
);
/// The type byte of a serialized Kyber1024 key (libsignal `kem.rs` at
/// `b2a5c30`; ADR 0012 V8).
const KYBER_1024_KEY_TYPE: u8 = 0x08;

/// Length of one encoded one-time prekey.
pub(crate) const ONE_TIME_ENCODED_LEN: usize =
    ID_LEN + CURVE_PUBLIC_KEY_LEN + ONE_TIME_PRIVATE_KEY_LEN;
/// Length of the encoded signed prekey.
pub(crate) const SIGNED_ENCODED_LEN: usize =
    ID_LEN + CREATED_LEN + CURVE_PUBLIC_KEY_LEN + SIGNATURE_LEN + SIGNED_PRIVATE_KEY_LEN;
/// Length of the encoded Kyber prekey.
pub(crate) const KYBER_ENCODED_LEN: usize =
    ID_LEN + CREATED_LEN + KYBER_PUBLIC_KEY_LEN + SIGNATURE_LEN + KYBER_SERIALIZED_SECRET_KEY_LEN;

/// The bytes are not the one canonical encoding. Carries no byte of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotCanonical;

/// A cursor over the authenticated plaintext. Every read is exact or fails.
pub(crate) struct Reader<'bytes>(&'bytes [u8]);

impl<'bytes> Reader<'bytes> {
    /// A reader over `bytes`.
    pub(crate) const fn new(bytes: &'bytes [u8]) -> Self {
        Self(bytes)
    }

    /// Whether every byte was read.
    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The next `N` bytes.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<&'bytes [u8; N], NotCanonical> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(NotCanonical)?;
        self.0 = rest;
        Ok(head)
    }

    /// The next byte.
    pub(crate) fn byte(&mut self) -> Result<u8, NotCanonical> {
        Ok(self.array::<1>()?[0])
    }

    fn id(&mut self) -> Result<u32, NotCanonical> {
        let id = u32::from_be_bytes(*self.array::<ID_LEN>()?);
        if (1..=MAX_PREKEY_ID).contains(&id) {
            Ok(id)
        } else {
            Err(NotCanonical)
        }
    }

    fn created(&mut self) -> Result<Timestamp, NotCanonical> {
        Ok(Timestamp::from_epoch_millis(u64::from_be_bytes(
            *self.array::<CREATED_LEN>()?,
        )))
    }

    /// Canonical form is decided by `bundle_wire` (ADR 0001 section 2.9), not by
    /// libsignal's `deserialize`, which keeps the 32 bytes as they came.
    fn curve_public_key(&mut self) -> Result<PublicKey, NotCanonical> {
        let bytes = self.array::<CURVE_PUBLIC_KEY_LEN>()?;
        bundle_wire::curve_public_key(bytes).map_err(|_| NotCanonical)
    }

    /// The type-byte allow-list is `bundle_wire`'s (ADR 0012 V8), so it holds
    /// whatever libsignal features are compiled in.
    fn kyber_public_key(&mut self) -> Result<kem::PublicKey, NotCanonical> {
        let bytes = self.array::<KYBER_PUBLIC_KEY_LEN>()?;
        bundle_wire::kyber_public_key(bytes).map_err(|_| NotCanonical)
    }

    /// A serialized Curve25519 private key, copied into a wiped block. Only
    /// the clamped form is accepted (libsignal serializes it clamped), and only
    /// when it derives `public_key`, the key stored beside it.
    fn curve_private_key<const N: usize>(
        &mut self,
        public_key: &PublicKey,
    ) -> Result<Secret<[u8; N]>, NotCanonical> {
        let bytes = self.array::<N>()?;
        let (first, last) = (bytes[0], bytes[N - 1]);
        let clamped = first.trailing_zeros() >= 3 && last >> 6 == 0b01;
        if !clamped || !derives_public_key(bytes, public_key) {
            return Err(NotCanonical);
        }
        wiped_copy(bytes).map_err(|_| NotCanonical)
    }

    fn signature(&mut self) -> Result<[u8; SIGNATURE_LEN], NotCanonical> {
        Ok(*self.array::<SIGNATURE_LEN>()?)
    }
}

/// Whether the Curve25519 private key `private_key` derives `public_key`,
/// compared in constant time. libsignal's own `KeyPair::from_public_and_private`
/// pairs any two valid encodings. The `PrivateKey` libsignal builds is a plain
/// `Copy` value the crate cannot wipe, as at `to_record` (ADR 0001 section 3).
fn derives_public_key(private_key: &[u8], public_key: &PublicKey) -> bool {
    let Ok(private_key) = PrivateKey::deserialize(private_key) else {
        return false;
    };
    let Ok(derived) = private_key.public_key() else {
        return false;
    };
    derived.serialize().ct_eq(&public_key.serialize()).into()
}

/// Whether the Kyber secret key embeds exactly the public key stored beside it
/// (`public_key` is the serialized form with its type byte), compared in
/// constant time.
fn kyber_secret_embeds_public_key(
    secret_key: &[u8; KYBER_SERIALIZED_SECRET_KEY_LEN],
    public_key: &[u8],
) -> bool {
    let embedded = secret_key.get(
        KYBER_EMBEDDED_PUBLIC_KEY_AT..KYBER_EMBEDDED_PUBLIC_KEY_AT + KYBER_PUBLIC_KEY_BODY_LEN,
    );
    match (embedded, public_key.split_first()) {
        (Some(embedded), Some((_type_byte, body))) => embedded.ct_eq(body).into(),
        _ => false,
    }
}

/// Whether the Kyber secret key decapsulates what is encapsulated to
/// `public_key`, which ties `dk_PKE` and `H(ek)` to `ek` (see the module
/// documentation; `z` is not covered). The encapsulation draws its randomness
/// from the crate's generator (ADR 0013), and the two shared secrets are
/// wiped and compared in constant time.
fn kyber_secret_decapsulates(secret_key: &[u8], public_key: &kem::PublicKey) -> bool {
    let Ok(secret_key) = kem::SecretKey::deserialize(secret_key) else {
        return false;
    };
    let Ok((encapsulated, ciphertext)) = public_key.encapsulate(&mut AbortingRng) else {
        return false;
    };
    let encapsulated = Zeroizing::new(encapsulated.into_vec());
    let Ok(decapsulated) = secret_key.decapsulate(&ciphertext) else {
        return false;
    };
    let decapsulated = Zeroizing::new(decapsulated.into_vec());
    encapsulated.ct_eq(&decapsulated).into()
}

impl OneTimePrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(&self.public_key.serialize());
        out.extend_from_slice(self.private_key.expose());
    }

    /// Reads one encoded one-time prekey.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, NotCanonical> {
        let id = PreKeyId::from(reader.id()?);
        let public_key = reader.curve_public_key()?;
        Ok(Self {
            id,
            private_key: reader.curve_private_key::<ONE_TIME_PRIVATE_KEY_LEN>(&public_key)?,
            public_key,
        })
    }
}

impl SignedPrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(&self.created.epoch_millis().to_be_bytes());
        out.extend_from_slice(&self.public_key.serialize());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(self.private_key.expose());
    }

    /// Reads the encoded signed prekey.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, NotCanonical> {
        let id = SignedPreKeyId::from(reader.id()?);
        let created = reader.created()?;
        let public_key = reader.curve_public_key()?;
        let signature = reader.signature()?;
        Ok(Self {
            id,
            created,
            signature,
            private_key: reader.curve_private_key::<SIGNED_PRIVATE_KEY_LEN>(&public_key)?,
            public_key,
        })
    }
}

impl KyberPrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(&self.created.epoch_millis().to_be_bytes());
        out.extend_from_slice(&self.public_key.serialize());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(self.private_key.expose());
    }

    /// Reads the encoded Kyber prekey.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, NotCanonical> {
        let id = KyberPreKeyId::from(reader.id()?);
        let created = reader.created()?;
        let public_key = reader.kyber_public_key()?;
        let signature = reader.signature()?;
        let secret = reader.array::<KYBER_SERIALIZED_SECRET_KEY_LEN>()?;
        if secret[0] != KYBER_1024_KEY_TYPE
            || !kyber_secret_embeds_public_key(secret, &public_key.serialize())
            || !kyber_secret_decapsulates(secret, &public_key)
        {
            return Err(NotCanonical);
        }
        Ok(Self {
            id,
            created,
            public_key,
            signature,
            private_key: wiped_copy(secret).map_err(|_| NotCanonical)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::KeyPair;

    use super::*;
    use crate::random::AbortingRng;

    fn kyber_pair() -> kem::KeyPair {
        kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut AbortingRng)
    }

    #[test]
    fn a_private_key_derives_its_own_public_key_and_no_other() {
        let pair = KeyPair::generate(&mut AbortingRng);
        let other = KeyPair::generate(&mut AbortingRng);
        let private = pair.private_key.serialize();
        assert!(derives_public_key(&private, &pair.public_key));
        assert!(!derives_public_key(&private, &other.public_key));
    }

    #[test]
    fn a_private_key_of_the_wrong_length_derives_nothing() {
        let pair = KeyPair::generate(&mut AbortingRng);
        let private = pair.private_key.serialize();
        assert!(!derives_public_key(&private[..31], &pair.public_key));
        assert!(!derives_public_key(&[], &pair.public_key));
    }

    /// Pins the offsets against libsignal at `b2a5c30`: the serialized secret
    /// key embeds the serialized public key (without its type byte) where the
    /// FIPS 203 layout says it does, for freshly generated keys.
    #[test]
    fn the_kyber_secret_key_embeds_the_public_key_where_fips_203_puts_it() {
        for _ in 0..3 {
            let pair = kyber_pair();
            let secret = pair.secret_key.serialize();
            let public = pair.public_key.serialize();
            assert_eq!(
                &secret[KYBER_EMBEDDED_PUBLIC_KEY_AT
                    ..KYBER_EMBEDDED_PUBLIC_KEY_AT + KYBER_PUBLIC_KEY_BODY_LEN],
                &public[1..]
            );
        }
    }

    #[test]
    fn a_kyber_secret_key_embeds_its_own_public_key_and_no_other() {
        let pair = kyber_pair();
        let other = kyber_pair();
        let secret: [u8; KYBER_SERIALIZED_SECRET_KEY_LEN] = pair
            .secret_key
            .serialize()
            .as_ref()
            .try_into()
            .expect("exact length");
        assert!(kyber_secret_embeds_public_key(
            &secret,
            &pair.public_key.serialize()
        ));
        assert!(!kyber_secret_embeds_public_key(
            &secret,
            &other.public_key.serialize()
        ));
    }

    #[test]
    fn a_kyber_public_key_of_the_wrong_length_is_not_embedded() {
        let pair = kyber_pair();
        let secret: [u8; KYBER_SERIALIZED_SECRET_KEY_LEN] = pair
            .secret_key
            .serialize()
            .as_ref()
            .try_into()
            .expect("exact length");
        let public = pair.public_key.serialize();
        assert!(!kyber_secret_embeds_public_key(&secret, &public[..1568]));
        assert!(!kyber_secret_embeds_public_key(&secret, &[]));
        assert!(!kyber_secret_embeds_public_key(&secret, &public[1..]));
    }

    fn kyber_secret_bytes(pair: &kem::KeyPair) -> Vec<u8> {
        pair.secret_key.serialize().into_vec()
    }

    #[test]
    fn a_kyber_secret_key_decapsulates_what_is_encapsulated_to_its_public_key() {
        let pair = kyber_pair();
        assert!(kyber_secret_decapsulates(
            &kyber_secret_bytes(&pair),
            &pair.public_key
        ));
    }

    #[test]
    fn a_kyber_secret_key_of_another_pair_does_not_decapsulate() {
        let pair = kyber_pair();
        let other = kyber_pair();
        assert!(!kyber_secret_decapsulates(
            &kyber_secret_bytes(&other),
            &pair.public_key
        ));
    }

    /// The decapsulation key is `dk_PKE (1536) ‖ ek (1568) ‖ H(ek) (32) ‖ z (32)`
    /// after one type byte. A changed byte of `dk_PKE` (first, middle, last) or
    /// of `H(ek)` makes the round-trip fail, though `ek` is untouched.
    #[test]
    fn a_changed_dk_pke_or_ek_hash_byte_breaks_the_decapsulation() {
        let pair = kyber_pair();
        let canonical = kyber_secret_bytes(&pair);
        let hash_at = KYBER_EMBEDDED_PUBLIC_KEY_AT + KYBER_PUBLIC_KEY_BODY_LEN;
        for (name, at) in [
            ("first dk_PKE byte", 1),
            ("middle dk_PKE byte", 1 + KYBER_DK_PKE_LEN / 2),
            ("last dk_PKE byte", KYBER_DK_PKE_LEN),
            ("first H(ek) byte", hash_at),
            ("last H(ek) byte", hash_at + 31),
        ] {
            assert!(
                kyber_secret_decapsulates(&canonical, &pair.public_key),
                "control for {name}"
            );
            let mut edited = canonical.clone();
            edited[at] ^= 1;
            assert!(
                kem::SecretKey::deserialize(&edited).is_ok(),
                "{name}: still a well-formed key"
            );
            assert!(
                !kyber_secret_decapsulates(&edited, &pair.public_key),
                "{name}"
            );
        }
    }

    /// Documented limit (module documentation): `z` is read only for a
    /// ciphertext that fails the re-encryption check, so the round-trip with a
    /// valid ciphertext cannot see a change in it. If this starts to fail, the
    /// limit is gone: update the module documentation.
    #[test]
    fn a_changed_kyber_rejection_seed_is_not_detected_a_documented_limit() {
        let pair = kyber_pair();
        let mut edited = kyber_secret_bytes(&pair);
        let z_at = KYBER_SERIALIZED_SECRET_KEY_LEN - 1;
        edited[z_at] ^= 1;
        assert!(kyber_secret_decapsulates(&edited, &pair.public_key));
    }

    #[test]
    fn a_kyber_secret_key_of_the_wrong_length_does_not_decapsulate() {
        let pair = kyber_pair();
        let canonical = kyber_secret_bytes(&pair);
        assert!(!kyber_secret_decapsulates(
            &canonical[..canonical.len() - 1],
            &pair.public_key
        ));
        assert!(!kyber_secret_decapsulates(&[], &pair.public_key));
    }
}
