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
//! is not Kyber1024. The decoder runs on bytes that already passed the AES-GCM tag,
//! so these checks are the canonical-form rule of the handbook, not a defence
//! against a forger.
//!
//! The encoders append to a [`Zeroizing`] buffer the caller reserved at full
//! size, so nothing is copied by a reallocation; the decoders copy each private
//! key into its wiped block at once.

use libsignal_protocol::{KyberPreKeyId, PreKeyId, PublicKey, SignedPreKeyId, Timestamp, kem};
use zeroize::Zeroizing;

use super::{
    KYBER_SERIALIZED_SECRET_KEY_LEN, KyberPrekeySecret, ONE_TIME_PRIVATE_KEY_LEN,
    OneTimePrekeySecret, SIGNED_PRIVATE_KEY_LEN, Secret, SignedPrekeySecret, wiped_copy,
};
use crate::{bundle_wire, prekeys::MAX_PREKEY_ID};

/// Length of a prekey id.
const ID_LEN: usize = 4;
/// Length of a creation time (milliseconds since the epoch).
const CREATED_LEN: usize = 8;
/// A canonical Curve25519 public key (type byte `0x05` and 32 bytes).
const CURVE_PUBLIC_KEY_LEN: usize = 33;
/// A serialized Kyber1024 public key (type byte `0x08` and 1568 bytes; ADR 0014
/// section 2.2).
const KYBER_PUBLIC_KEY_LEN: usize = 1569;
/// The `XEdDSA` signature of the identity key over a prekey's public key.
const SIGNATURE_LEN: usize = 64;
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
    /// the clamped form is accepted: libsignal serializes it clamped.
    fn curve_private_key<const N: usize>(&mut self) -> Result<Secret<[u8; N]>, NotCanonical> {
        let bytes = self.array::<N>()?;
        let (first, last) = (bytes[0], bytes[N - 1]);
        let clamped = first.trailing_zeros() >= 3 && last >> 6 == 0b01;
        if !clamped {
            return Err(NotCanonical);
        }
        wiped_copy(bytes).map_err(|_| NotCanonical)
    }

    fn signature(&mut self) -> Result<Vec<u8>, NotCanonical> {
        Ok(self.array::<SIGNATURE_LEN>()?.to_vec())
    }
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
        Ok(Self {
            id: PreKeyId::from(reader.id()?),
            public_key: reader.curve_public_key()?,
            private_key: reader.curve_private_key::<ONE_TIME_PRIVATE_KEY_LEN>()?,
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
        Ok(Self {
            id: SignedPreKeyId::from(reader.id()?),
            created: reader.created()?,
            public_key: reader.curve_public_key()?,
            signature: reader.signature()?,
            private_key: reader.curve_private_key::<SIGNED_PRIVATE_KEY_LEN>()?,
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
        if secret[0] != KYBER_1024_KEY_TYPE {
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
