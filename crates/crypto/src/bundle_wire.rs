// SPDX-License-Identifier: AGPL-3.0-only
//! Byte format of a [`crate::prekeys::PublicBundle`] (crate-private).
//!
//! libsignal's `PreKeyBundle` has no serialization of its own. This fixed
//! layout lets the skeleton carry a bundle between processes; the permanent
//! record format (protobuf in `crates/proto`, published in the swarms) is a
//! later card and replaces it. The layout is exact: every field has a fixed
//! length, so any other total length is refused before a field is read, and
//! there is no field a decoder could grow without bound.
//!
//! ```text
//! version(1)=1 | registration_id(4 BE) | device_id(1)
//! | one_time_prekey_id(4 BE) | one_time_prekey(33)
//! | signed_prekey_id(4 BE) | signed_prekey(33) | signed_prekey_signature(64)
//! | kyber_prekey_id(4 BE) | kyber_prekey(1569) | kyber_prekey_signature(64)
//! | identity_key(33)
//! ```
//!
//! The identity key goes through [`IdentityPublicKey::from_serialized`]
//! (ADR 0001 section 2.9) before the bundle is built; the signatures are
//! checked later, by libsignal, when a session is started from the bundle.

use libsignal_protocol::{
    IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, PublicKey, SignedPreKeyId, kem,
};

use crate::curve_key::PUBLIC_KEY_LEN;
use crate::device::DeviceId;
use crate::error::{CryptoError, internal};
use crate::identity::IdentityPublicKey;

/// Format version byte.
const WIRE_VERSION: u8 = 1;
/// Serialized Kyber1024 public key: one type byte plus 1568 key bytes.
pub(crate) const KYBER_PUBLIC_KEY_LEN: usize = 1569;
/// `XEdDSA` signature length.
const SIGNATURE_LEN: usize = 64;
/// Total length of the format, summed from the layout above.
pub(crate) const WIRE_LEN: usize = 1
    + 4
    + 1
    + (4 + PUBLIC_KEY_LEN)
    + (4 + PUBLIC_KEY_LEN + SIGNATURE_LEN)
    + (4 + KYBER_PUBLIC_KEY_LEN + SIGNATURE_LEN)
    + PUBLIC_KEY_LEN;

/// A bundle read from bytes, with its identity key already validated.
pub(crate) struct DecodedBundle {
    pub(crate) bundle: PreKeyBundle,
    pub(crate) identity: IdentityPublicKey,
    pub(crate) device_id: DeviceId,
}

/// Serializes `bundle` in the fixed layout.
pub(crate) fn encode(bundle: &PreKeyBundle) -> Result<Vec<u8>, CryptoError> {
    let (one_time_id, one_time_key) = bundle
        .pre_key_id()
        .map_err(internal)?
        .zip(bundle.pre_key_public().map_err(internal)?)
        .ok_or(CryptoError::Internal)?;
    let device = u8::try_from(u32::from(bundle.device_id().map_err(internal)?))
        .map_err(|_| CryptoError::Internal)?;

    let mut out = Vec::with_capacity(WIRE_LEN);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&bundle.registration_id().map_err(internal)?.to_be_bytes());
    out.push(device);
    out.extend_from_slice(&u32::from(one_time_id).to_be_bytes());
    out.extend_from_slice(&one_time_key.serialize());
    out.extend_from_slice(&u32::from(bundle.signed_pre_key_id().map_err(internal)?).to_be_bytes());
    out.extend_from_slice(
        &bundle
            .signed_pre_key_public()
            .map_err(internal)?
            .serialize(),
    );
    out.extend_from_slice(bundle.signed_pre_key_signature().map_err(internal)?);
    out.extend_from_slice(&u32::from(bundle.kyber_pre_key_id().map_err(internal)?).to_be_bytes());
    out.extend_from_slice(&bundle.kyber_pre_key_public().map_err(internal)?.serialize());
    out.extend_from_slice(bundle.kyber_pre_key_signature().map_err(internal)?);
    out.extend_from_slice(&bundle.identity_key().map_err(internal)?.serialize());
    Ok(out)
}

/// Reads a bundle from the fixed layout.
///
/// # Errors
///
/// [`CryptoError::InvalidBundle`] for a wrong length or version, a key libsignal
/// cannot read, or a non-canonical identity key.
pub(crate) fn decode(bytes: &[u8]) -> Result<DecodedBundle, CryptoError> {
    if bytes.len() != WIRE_LEN {
        return Err(CryptoError::InvalidBundle);
    }
    let mut reader = Reader(bytes);
    if reader.byte()? != WIRE_VERSION {
        return Err(CryptoError::InvalidBundle);
    }
    let registration_id = reader.u32()?;
    let device_id = DeviceId::new(reader.byte()?).map_err(|_| CryptoError::InvalidBundle)?;
    let one_time_id = PreKeyId::from(reader.u32()?);
    let one_time_key = reader.public_key()?;
    let signed_id = SignedPreKeyId::from(reader.u32()?);
    let signed_key = reader.public_key()?;
    let signed_signature = reader.take(SIGNATURE_LEN)?.to_vec();
    let kyber_id = KyberPreKeyId::from(reader.u32()?);
    let kyber_key = kem::PublicKey::deserialize(reader.take(KYBER_PUBLIC_KEY_LEN)?)
        .map_err(|_| CryptoError::InvalidBundle)?;
    let kyber_signature = reader.take(SIGNATURE_LEN)?.to_vec();
    let identity = IdentityPublicKey::from_serialized(reader.take(PUBLIC_KEY_LEN)?)
        .map_err(|_| CryptoError::InvalidBundle)?;

    let identity_key = identity
        .to_libsignal()
        .map(IdentityKey::new)
        .map_err(|_| CryptoError::InvalidBundle)?;
    let bundle = PreKeyBundle::new(
        registration_id,
        device_id.to_libsignal()?,
        Some((one_time_id, one_time_key)),
        signed_id,
        signed_key,
        signed_signature,
        kyber_id,
        kyber_key,
        kyber_signature,
        identity_key,
    )
    .map_err(|_| CryptoError::InvalidBundle)?;
    Ok(DecodedBundle {
        bundle,
        identity,
        device_id,
    })
}

/// A cursor over the input that never reads past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], CryptoError> {
        let (head, tail) = self
            .0
            .split_at_checked(length)
            .ok_or(CryptoError::InvalidBundle)?;
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, CryptoError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(CryptoError::InvalidBundle)
    }

    fn u32(&mut self) -> Result<u32, CryptoError> {
        let bytes = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| CryptoError::InvalidBundle)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn public_key(&mut self) -> Result<PublicKey, CryptoError> {
        PublicKey::deserialize(self.take(PUBLIC_KEY_LEN)?).map_err(|_| CryptoError::InvalidBundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summed_length_matches_the_documented_layout() {
        assert_eq!(WIRE_LEN, 1814);
    }

    #[test]
    fn the_reader_refuses_to_read_past_the_end() {
        let mut reader = Reader(&[1, 2, 3]);
        assert_eq!(reader.take(4), Err(CryptoError::InvalidBundle));
        assert_eq!(reader.take(3).expect("fits"), &[1, 2, 3]);
        assert_eq!(reader.byte(), Err(CryptoError::InvalidBundle));
    }
}
