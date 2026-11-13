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
//! set or a value of p or more; `CurvePublicKey::from_serialized`, ADR 0001
//! section 2.9), a Kyber public key whose type byte is not ML-KEM-1024 (`0x0A`,
//! ADR 0012 section 4 card PQ-15; `KemPublicKey::from_serialized`), a Curve25519
//! private key that
//! is not clamped (libsignal serializes it clamped, so another bit pattern is
//! a second encoding of the same key), and a Kyber secret key whose type byte
//! is not ML-KEM-1024. A stored round-3 `Kyber1024` prekey (`0x08`) is refused,
//! never converted. It also refuses a pair that does not belong together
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

use libsignal_protocol::{KyberPreKeyId, PreKeyId, SignedPreKeyId, Timestamp};
use zeroize::Zeroizing;

use super::{
    KYBER_SERIALIZED_SECRET_KEY_LEN, KyberPrekeySecret, ONE_TIME_PRIVATE_KEY_LEN,
    OneTimePrekeySecret, SIGNATURE_LEN, SIGNED_PRIVATE_KEY_LEN, SignedPrekeySecret,
};
use crate::keys::{
    CurvePrivateKey, CurvePublicKey, KEM_PUBLIC_KEY_LEN, KemPublicKey, KemSecretKey, PUBLIC_KEY_LEN,
};
use crate::prekeys::MAX_PREKEY_ID;

/// Length of a prekey id.
const ID_LEN: usize = 4;
/// Length of a creation time (milliseconds since the epoch).
const CREATED_LEN: usize = 8;
/// A canonical Curve25519 public key (type byte `0x05` and 32 bytes).
const CURVE_PUBLIC_KEY_LEN: usize = PUBLIC_KEY_LEN;
/// A serialized ML-KEM-1024 public key (type byte `0x0A` and 1568 bytes; ADR
/// 0014 section 2.2).
const KYBER_PUBLIC_KEY_LEN: usize = KEM_PUBLIC_KEY_LEN;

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

    /// Canonical form is decided by `CurvePublicKey` (ADR 0001 section 2.9),
    /// not by libsignal's `deserialize`, which keeps the 32 bytes as they came.
    fn curve_public_key(&mut self) -> Result<CurvePublicKey, NotCanonical> {
        let bytes = self.array::<CURVE_PUBLIC_KEY_LEN>()?;
        CurvePublicKey::from_serialized(bytes).map_err(|_| NotCanonical)
    }

    /// The type-byte rule is `KemPublicKey`'s (ADR 0012 section 4 card PQ-15),
    /// so it holds whatever KEM types libsignal reads.
    fn kyber_public_key(&mut self) -> Result<KemPublicKey, NotCanonical> {
        let bytes = self.array::<KYBER_PUBLIC_KEY_LEN>()?;
        KemPublicKey::from_serialized(bytes).map_err(|_| NotCanonical)
    }

    /// A serialized Curve25519 private key, copied into a wiped block. Only
    /// the clamped form is accepted (libsignal serializes it clamped), and only
    /// when it derives `public_key`, the key stored beside it.
    fn curve_private_key(
        &mut self,
        public_key: &CurvePublicKey,
    ) -> Result<CurvePrivateKey, NotCanonical> {
        let bytes = self.array::<ONE_TIME_PRIVATE_KEY_LEN>()?;
        CurvePrivateKey::from_clamped_for(bytes, public_key).ok_or(NotCanonical)
    }

    fn signature(&mut self) -> Result<[u8; SIGNATURE_LEN], NotCanonical> {
        Ok(*self.array::<SIGNATURE_LEN>()?)
    }
}

impl OneTimePrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(self.public_key.as_bytes());
        out.extend_from_slice(self.private_key.expose());
    }

    /// Reads one encoded one-time prekey.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, NotCanonical> {
        let id = PreKeyId::from(reader.id()?);
        let public_key = reader.curve_public_key()?;
        Ok(Self {
            id,
            private_key: reader.curve_private_key(&public_key)?,
            public_key,
        })
    }
}

impl SignedPrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(&self.created.epoch_millis().to_be_bytes());
        out.extend_from_slice(self.public_key.as_bytes());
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
            private_key: reader.curve_private_key(&public_key)?,
            public_key,
        })
    }
}

impl KyberPrekeySecret {
    /// Appends the encoding to `out`.
    pub(crate) fn encode_into(&self, out: &mut Zeroizing<Vec<u8>>) {
        out.extend_from_slice(&u32::from(self.id).to_be_bytes());
        out.extend_from_slice(&self.created.epoch_millis().to_be_bytes());
        out.extend_from_slice(self.public_key.as_bytes());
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
        let private_key = KemSecretKey::from_serialized(secret, &public_key).ok_or(NotCanonical)?;
        Ok(Self {
            id,
            created,
            public_key,
            signature,
            private_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::{KyberPreKeyId, Timestamp};
    use zeroize::Zeroizing;

    use super::{KYBER_ENCODED_LEN, KyberPrekeySecret, NotCanonical, Reader};
    use crate::keys::test_support::real_kyber1024_pair_bytes;
    use crate::keys::{KEM_PUBLIC_KEY_LEN, generate_kem_pair};

    /// Where the public key and the secret key start in an encoded Kyber
    /// prekey (module documentation).
    const PUBLIC_AT: usize = 4 + 8;
    const SECRET_AT: usize = PUBLIC_AT + KEM_PUBLIC_KEY_LEN + 64;

    /// The encoding of a freshly generated ML-KEM-1024 prekey.
    fn encoded_mlkem_prekey() -> Zeroizing<Vec<u8>> {
        let (public, secret) = generate_kem_pair().expect("pair");
        let prekey = KyberPrekeySecret::new(
            KyberPreKeyId::from(7),
            Timestamp::from_epoch_millis(1_700_000_000_000),
            public,
            secret,
            [0x33; 64],
        );
        let mut out = Zeroizing::new(Vec::with_capacity(KYBER_ENCODED_LEN));
        prekey.encode_into(&mut out);
        assert_eq!(out.len(), KYBER_ENCODED_LEN);
        out
    }

    fn decode(bytes: &[u8]) -> Result<KyberPrekeySecret, NotCanonical> {
        let mut reader = Reader::new(bytes);
        let decoded = KyberPrekeySecret::decode(&mut reader);
        assert!(decoded.is_err() || reader.is_empty(), "every byte read");
        decoded
    }

    /// A stored round-3 `Kyber1024` prekey (stale state): a real libsignal
    /// `Kyber1024` pair in both halves of an otherwise valid encoding is
    /// refused, never read or converted.
    #[test]
    fn a_stored_kyber1024_public_key_is_refused() {
        let canonical = encoded_mlkem_prekey();
        assert!(decode(&canonical).is_ok(), "control");
        let (public, secret) = real_kyber1024_pair_bytes();
        let mut stale = canonical.to_vec();
        stale[PUBLIC_AT..PUBLIC_AT + KEM_PUBLIC_KEY_LEN].copy_from_slice(&public);
        stale[SECRET_AT..].copy_from_slice(&secret);
        assert_eq!(stale[PUBLIC_AT], 0x08);
        assert_eq!(decode(&stale).err(), Some(NotCanonical));
    }

    /// The secret half alone: the type byte of the stored ML-KEM-1024 secret key
    /// edited to `0x08`. Its embedded public key still matches the stored one
    /// (the embed check compares the bytes after the type byte), so the type
    /// check and the decapsulation round trip are the refusals.
    #[test]
    fn a_stored_kyber1024_secret_key_is_refused() {
        let canonical = encoded_mlkem_prekey();
        assert!(decode(&canonical).is_ok(), "control");
        let mut stale = canonical.to_vec();
        assert_eq!(stale[SECRET_AT], 0x0A);
        stale[SECRET_AT] = 0x08;
        assert_eq!(
            stale[SECRET_AT + 1 + 1536..SECRET_AT + 1 + 1536 + 1568],
            stale[PUBLIC_AT + 1..PUBLIC_AT + KEM_PUBLIC_KEY_LEN],
            "the embedded public key is unchanged"
        );
        assert_eq!(decode(&stale).err(), Some(NotCanonical));
    }
}
