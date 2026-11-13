// SPDX-License-Identifier: AGPL-3.0-only
//! The static part of a device bundle (`DeviceBundle`, ADR 0014 §2.2, §2.6):
//! its validated values, the bytes the device key signs and its protobuf form.
//!
//! The signed layout (ADR 0014 §2.6; ADR 0001 §2.3 \[A14\]), integers big-endian,
//! every part of fixed length, so there is no length prefix and one value has
//! one encoding:
//!
//! ```text
//! "pigeon.device-bundle.v1" || account_id (32) || u8 device_id || u64 version
//! || u32 registration_id || identity_public_key (33) || device_auth_public_key (33)
//! || u32 signed_prekey_id || signed_prekey (33) || signed_prekey_signature (64)
//! || u32 kyber_prekey_id || kyber_prekey (1569) || kyber_prekey_signature (64)
//! ```

use prost::Message as _;

use super::error::{DirectoryEncodingError, DirectoryField};
use super::limits::{
    CURVE_PUBLIC_KEY_BYTES, DEVICE_BUNDLE_CONTENT_BYTES, KYBER_PREKEY_BYTES,
    MAX_DEVICE_BUNDLE_BYTES, ML_KEM_1024_KEY_TYPE, SIGNATURE_BYTES,
};
use super::{DEVICE_BUNDLE_DOMAIN, decode_canonical, device_id_from_wire, exact, wire};
use crate::identity_records::ACCOUNT_ID_BYTES;

/// A signed prekey as the bundle carries it: libsignal's id, the 33-byte key
/// and the identity's `XEdDSA` signature over the serialized key. Plain bytes:
/// `pigeon-crypto` checks the key form and the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedPrekey {
    /// libsignal's signed prekey id.
    pub id: u32,
    /// The serialized Curve25519 key.
    pub public_key: [u8; CURVE_PUBLIC_KEY_BYTES],
    /// The identity's signature over `public_key`.
    pub signature: [u8; SIGNATURE_BYTES],
}

/// A Kyber prekey (ML-KEM-1024 of FIPS 203) as the bundle carries it. The type
/// byte is checked here (`0x0A` only); the rest of the key form is
/// `pigeon-crypto`'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KyberPrekey {
    /// libsignal's Kyber prekey id.
    pub id: u32,
    /// The serialized key, type byte first.
    pub public_key: Box<[u8; KYBER_PREKEY_BYTES]>,
    /// The identity's signature over `public_key`.
    pub signature: [u8; SIGNATURE_BYTES],
}

/// The validated values of a `DeviceBundle`. Public data.
///
/// Built from the wire only through [`DeviceBundle::decode`] or
/// [`DeviceBundle::from_wire`], which check every exact length, the device id
/// as a `uint32` before it is narrowed and the Kyber type byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceBundle {
    /// The account (32 bytes).
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The device id, in `1..=127`.
    pub device_id: u8,
    /// Strictly increasing per (account, device id) (ADR 0014 §2.9).
    pub version: u64,
    /// libsignal's registration id (unsigned by the identity, ADR 0011 §2.6).
    pub registration_id: u32,
    /// The account identity key.
    pub identity_public_key: [u8; CURVE_PUBLIC_KEY_BYTES],
    /// The device authentication key that signed the bundle.
    pub device_auth_public_key: [u8; CURVE_PUBLIC_KEY_BYTES],
    /// The signed prekey.
    pub signed_prekey: SignedPrekey,
    /// The Kyber prekey.
    pub kyber_prekey: KyberPrekey,
    /// The device key's `XEdDSA` signature over [`DeviceBundle::signed_message`].
    pub signature: [u8; SIGNATURE_BYTES],
}

impl DeviceBundle {
    /// `domain || layout` (module documentation): the exact bytes the device
    /// key signs, rebuilt from the values (ADR 0011 §2.1). Every part has a
    /// fixed length, so nothing can fail here.
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut message =
            Vec::with_capacity(DEVICE_BUNDLE_DOMAIN.len() + DEVICE_BUNDLE_CONTENT_BYTES);
        message.extend_from_slice(DEVICE_BUNDLE_DOMAIN);
        message.extend_from_slice(&self.account_id);
        message.push(self.device_id);
        message.extend_from_slice(&self.version.to_be_bytes());
        message.extend_from_slice(&self.registration_id.to_be_bytes());
        message.extend_from_slice(&self.identity_public_key);
        message.extend_from_slice(&self.device_auth_public_key);
        message.extend_from_slice(&self.signed_prekey.id.to_be_bytes());
        message.extend_from_slice(&self.signed_prekey.public_key);
        message.extend_from_slice(&self.signed_prekey.signature);
        message.extend_from_slice(&self.kyber_prekey.id.to_be_bytes());
        message.extend_from_slice(self.kyber_prekey.public_key.as_slice());
        message.extend_from_slice(&self.kyber_prekey.signature);
        message
    }

    /// Checks the rules the types do not hold: the device id range and the
    /// Kyber type byte.
    ///
    /// # Errors
    ///
    /// The first rule the values break.
    pub fn validate(&self) -> Result<(), DirectoryEncodingError> {
        device_id_from_wire(u32::from(self.device_id))?;
        let key_type = self.kyber_prekey.public_key[0];
        if key_type != ML_KEM_1024_KEY_TYPE {
            return Err(DirectoryEncodingError::InvalidKyberKeyType(key_type));
        }
        Ok(())
    }

    /// Encodes after validating, so a sender never produces a bundle its peer
    /// would refuse.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn encode(&self) -> Result<Vec<u8>, DirectoryEncodingError> {
        Ok(self.to_wire()?.encode_to_vec())
    }

    /// Decodes an untrusted `DeviceBundle`: size cap
    /// ([`MAX_DEVICE_BUNDLE_BYTES`]) before protobuf, then the fields, then
    /// the canonical re-encode check.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryEncodingError> {
        decode_canonical(
            bytes,
            MAX_DEVICE_BUNDLE_BYTES,
            |bytes| {
                let message = wire::DeviceBundle::decode(bytes)
                    .map_err(|_| DirectoryEncodingError::Malformed)?;
                Self::from_wire(&message)
            },
            |bundle| bundle.to_wire().map(|message| message.encode_to_vec()),
        )
    }

    /// The protobuf message, after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn to_wire(&self) -> Result<wire::DeviceBundle, DirectoryEncodingError> {
        self.validate()?;
        Ok(wire::DeviceBundle {
            account_id: self.account_id.to_vec(),
            device_id: u32::from(self.device_id),
            version: self.version,
            registration_id: self.registration_id,
            identity_public_key: self.identity_public_key.to_vec(),
            device_auth_public_key: self.device_auth_public_key.to_vec(),
            signed_prekey: Some(wire::PublicPrekey {
                id: self.signed_prekey.id,
                public_key: self.signed_prekey.public_key.to_vec(),
                signature: self.signed_prekey.signature.to_vec(),
            }),
            kyber_prekey: Some(wire::PublicPrekey {
                id: self.kyber_prekey.id,
                public_key: self.kyber_prekey.public_key.to_vec(),
                signature: self.kyber_prekey.signature.to_vec(),
            }),
            signature: self.signature.to_vec(),
        })
    }

    /// The values of a decoded protobuf message (for example the bundle inside
    /// a `PublishBundleRequest` or a `FetchBundleResponse`, whose canonical
    /// form the caller checked on the whole message). The device id is checked
    /// as received, a `uint32`, before it is narrowed (ADR 0014 §2.5 step 2).
    ///
    /// # Errors
    ///
    /// The first field that breaks a rule.
    pub fn from_wire(message: &wire::DeviceBundle) -> Result<Self, DirectoryEncodingError> {
        let device_id = device_id_from_wire(message.device_id)?;
        let signed = message
            .signed_prekey
            .as_ref()
            .ok_or(DirectoryEncodingError::Missing(
                DirectoryField::SignedPrekey,
            ))?;
        let kyber = message
            .kyber_prekey
            .as_ref()
            .ok_or(DirectoryEncodingError::Missing(DirectoryField::KyberPrekey))?;
        let bundle = Self {
            account_id: exact(&message.account_id, DirectoryField::AccountId)?,
            device_id,
            version: message.version,
            registration_id: message.registration_id,
            identity_public_key: exact(
                &message.identity_public_key,
                DirectoryField::IdentityPublicKey,
            )?,
            device_auth_public_key: exact(
                &message.device_auth_public_key,
                DirectoryField::DeviceAuthPublicKey,
            )?,
            signed_prekey: SignedPrekey {
                id: signed.id,
                public_key: exact(&signed.public_key, DirectoryField::SignedPrekeyPublicKey)?,
                signature: exact(&signed.signature, DirectoryField::SignedPrekeySignature)?,
            },
            kyber_prekey: KyberPrekey {
                id: kyber.id,
                public_key: Box::new(exact(
                    &kyber.public_key,
                    DirectoryField::KyberPrekeyPublicKey,
                )?),
                signature: exact(&kyber.signature, DirectoryField::KyberPrekeySignature)?,
            },
            signature: exact(&message.signature, DirectoryField::Signature)?,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}
