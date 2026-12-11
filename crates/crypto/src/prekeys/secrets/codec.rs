// SPDX-License-Identifier: AGPL-3.0-only
//! The byte form of the three private prekey holders, for sealing under the
//! root key (`crate::local_protection::prekey_wrap`): one-time prekey 69 bytes,
//! signed prekey 141 bytes, Kyber prekey 4814 bytes.
//!
//! Every field has a fixed length, so a value has one encoding. The decoder
//! refuses what the encoder never writes: an id outside `1..=MAX_PREKEY_ID`
//! (ADR 0014 section 2.6), a non-canonical Curve25519 public key (ADR 0001
//! section 2.9), a Kyber key whose type byte is not ML-KEM-1024 (`0x0A`, ADR
//! 0012), an unclamped private key, and a pair that does not belong together
//! (the private key derives the public one; the Kyber secret key embeds the
//! stored public key and passes a decapsulation round-trip). The rejection seed
//! `z` stays unchecked, a documented limit. The encoders append to a reserved
//! [`Zeroizing`] buffer. Layouts and reasons: ADR 0014 section 2.6.3,
//! `prekeys/secrets/codec.rs`.

use zeroize::Zeroizing;

use super::{
    KYBER_SERIALIZED_SECRET_KEY_LEN, KyberPrekeySecret, ONE_TIME_PRIVATE_KEY_LEN,
    OneTimePrekeySecret, SIGNATURE_LEN, SIGNED_PRIVATE_KEY_LEN, SignedPrekeySecret,
};
use crate::prekeys::MAX_PREKEY_ID;
use crate::random::AbortingRng;
use crate::secret::Secret;
use pigeon_keys::curve::CurvePrivateKey;
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::curve::PUBLIC_KEY_LEN;
use pigeon_keys::ids::{KyberPrekeyId, OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId};
use pigeon_keys::kem::KEM_PUBLIC_KEY_LEN;
use pigeon_keys::kem::KemPublicKey;
use pigeon_keys::kem::KemSecretKey;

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

    fn created(&mut self) -> Result<PrekeyTimestamp, NotCanonical> {
        Ok(PrekeyTimestamp::from_epoch_millis(u64::from_be_bytes(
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
        let mut secret = Secret::zeroed();
        secret
            .fill_in_place()
            .copy_from_slice(self.array::<ONE_TIME_PRIVATE_KEY_LEN>()?);
        CurvePrivateKey::from_clamped_for(secret, public_key).ok_or(NotCanonical)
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
        let id = OneTimePrekeyId::from(reader.id()?);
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
        let id = SignedPrekeyId::from(reader.id()?);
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
        let id = KyberPrekeyId::from(reader.id()?);
        let created = reader.created()?;
        let public_key = reader.kyber_public_key()?;
        let signature = reader.signature()?;
        let secret = reader.array::<KYBER_SERIALIZED_SECRET_KEY_LEN>()?;
        let private_key = KemSecretKey::from_serialized(secret, &public_key, &mut AbortingRng)
            .ok_or(NotCanonical)?;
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
    use zeroize::Zeroizing;

    use super::{KYBER_ENCODED_LEN, KyberPrekeySecret, NotCanonical, Reader};
    use crate::random::AbortingRng;
    use pigeon_keys::ids::{KyberPrekeyId, PrekeyTimestamp};
    use pigeon_keys::kem::KEM_PUBLIC_KEY_LEN;
    use pigeon_keys::kem::generate_pair as generate_kem_pair;
    use pigeon_keys::test_support::real_kyber1024_pair_bytes;

    /// Where the public key and the secret key start in an encoded Kyber
    /// prekey (module documentation).
    const PUBLIC_AT: usize = 4 + 8;
    const SECRET_AT: usize = PUBLIC_AT + KEM_PUBLIC_KEY_LEN + 64;

    /// The encoding of a freshly generated ML-KEM-1024 prekey.
    fn encoded_mlkem_prekey() -> Zeroizing<Vec<u8>> {
        let (public, secret) = generate_kem_pair(&mut AbortingRng).expect("pair");
        let prekey = KyberPrekeySecret::new(
            KyberPrekeyId::from(7),
            PrekeyTimestamp::from_epoch_millis(1_700_000_000_000),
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
        let (public, secret) = real_kyber1024_pair_bytes(&mut AbortingRng);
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
