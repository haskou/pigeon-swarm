// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's `PreKeyBundle`, built from and read into the key newtypes.
//! Nothing outside this module calls the bundle constructor or a getter that
//! returns a key. The identity key travels as its curve key; `pigeon-crypto`
//! wraps it in its own identity type.

use libsignal_protocol::{IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, SignedPreKeyId};
use pigeon_crypto_base::device::DeviceId;

use crate::curve::{CurvePublicKey, SIGNATURE_LEN};
use crate::error::{KeysError, internal};
use crate::ids::libsignal_device_id;
use crate::kem::KemPublicKey;

/// The one-time prekey part of a bundle: its id and public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OneTimePart {
    /// The prekey id.
    pub id: u32,
    /// The public key.
    pub key: CurvePublicKey,
}

/// The signed prekey part of a bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedPart {
    /// The prekey id.
    pub id: u32,
    /// The public key.
    pub key: CurvePublicKey,
    /// The identity key's signature over the serialized public key.
    pub signature: [u8; SIGNATURE_LEN],
}

/// The Kyber prekey part of a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KyberPart {
    /// The prekey id.
    pub id: u32,
    /// The public key.
    pub key: KemPublicKey,
    /// The identity key's signature over the serialized public key.
    pub signature: [u8; SIGNATURE_LEN],
}

/// Every field of a prekey bundle, as the key newtypes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleParts {
    /// The device's registration id.
    pub registration_id: u32,
    /// The device the bundle belongs to.
    pub device_id: DeviceId,
    /// The one-time prekey, if the bundle carries one.
    pub one_time: Option<OneTimePart>,
    /// The signed prekey.
    pub signed: SignedPart,
    /// The Kyber prekey.
    pub kyber: KyberPart,
    /// The identity key, as its canonical curve key.
    pub identity: CurvePublicKey,
}

/// libsignal's prekey bundle behind a field private to the key adapter. Built
/// only by [`build`]; no method returns a libsignal value.
#[derive(Clone)]
pub struct SignalPreKeyBundle(pub(crate) PreKeyBundle);

impl SignalPreKeyBundle {
    /// Whether the bundle carries a one-time prekey.
    #[must_use]
    pub fn has_one_time_prekey(&self) -> bool {
        matches!(self.0.pre_key_id(), Ok(Some(_)))
    }
}

/// Builds libsignal's bundle from `parts`.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal refuses a value, which parts built
/// from the newtypes never cause.
pub fn build(parts: &BundleParts) -> Result<SignalPreKeyBundle, KeysError> {
    let one_time = match &parts.one_time {
        Some(part) => Some((
            PreKeyId::from(part.id),
            part.key.to_libsignal_key().map_err(internal)?,
        )),
        None => None,
    };
    PreKeyBundle::new(
        parts.registration_id,
        libsignal_device_id(parts.device_id)?,
        one_time,
        SignedPreKeyId::from(parts.signed.id),
        parts.signed.key.to_libsignal_key().map_err(internal)?,
        parts.signed.signature.to_vec(),
        KyberPreKeyId::from(parts.kyber.id),
        parts.kyber.key.to_libsignal_key()?,
        parts.kyber.signature.to_vec(),
        IdentityKey::new(parts.identity.to_libsignal_key().map_err(internal)?),
    )
    .map(SignalPreKeyBundle)
    .map_err(internal)
}

/// Reads every field of `bundle` through the canonical parsers.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot read its own bundle or a key
/// in it is not canonical, which a bundle built by [`build`] never is.
pub fn read(bundle: &SignalPreKeyBundle) -> Result<BundleParts, KeysError> {
    let bundle = &bundle.0;
    let one_time = match (
        bundle.pre_key_id().map_err(internal)?,
        bundle.pre_key_public().map_err(internal)?,
    ) {
        (Some(id), Some(key)) => Some(OneTimePart {
            id: u32::from(id),
            key: CurvePublicKey::from_libsignal_key(&key).map_err(internal)?,
        }),
        (None, None) => None,
        _ => return Err(KeysError::Internal),
    };
    let device = u8::try_from(u32::from(bundle.device_id().map_err(internal)?))
        .map_err(|_| KeysError::Internal)?;
    let signed_key = bundle.signed_pre_key_public().map_err(internal)?;
    let identity_key = bundle.identity_key().map_err(internal)?;
    Ok(BundleParts {
        registration_id: bundle.registration_id().map_err(internal)?,
        device_id: DeviceId::new(device).map_err(|_| KeysError::Internal)?,
        one_time,
        signed: SignedPart {
            id: u32::from(bundle.signed_pre_key_id().map_err(internal)?),
            key: CurvePublicKey::from_libsignal_key(&signed_key).map_err(internal)?,
            signature: bundle
                .signed_pre_key_signature()
                .map_err(internal)?
                .try_into()
                .map_err(internal)?,
        },
        kyber: KyberPart {
            id: u32::from(bundle.kyber_pre_key_id().map_err(internal)?),
            key: KemPublicKey::from_libsignal_key(
                bundle.kyber_pre_key_public().map_err(internal)?,
            )?,
            signature: bundle
                .kyber_pre_key_signature()
                .map_err(internal)?
                .try_into()
                .map_err(internal)?,
        },
        identity: CurvePublicKey::from_libsignal_key(identity_key.public_key())
            .map_err(internal)?,
    })
}
