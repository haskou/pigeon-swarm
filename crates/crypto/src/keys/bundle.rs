// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's `PreKeyBundle`, built from and read into the key newtypes.
//! Nothing outside this module calls the bundle constructor or a
//! getter that returns a key.

use libsignal_protocol::{IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, SignedPreKeyId};
use pigeon_crypto_base::device::DeviceId;

use super::ids::libsignal_device_id;
use super::{CurvePublicKey, KemPublicKey, SIGNATURE_LEN};
use crate::error::{CryptoError, internal};
use crate::identity::IdentityPublicKey;

/// The one-time prekey part of a bundle: its id and public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OneTimePart {
    /// The prekey id.
    pub(crate) id: u32,
    /// The public key.
    pub(crate) key: CurvePublicKey,
}

/// The signed prekey part of a bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SignedPart {
    /// The prekey id.
    pub(crate) id: u32,
    /// The public key.
    pub(crate) key: CurvePublicKey,
    /// The identity key's signature over the serialized public key.
    pub(crate) signature: [u8; SIGNATURE_LEN],
}

/// The Kyber prekey part of a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KyberPart {
    /// The prekey id.
    pub(crate) id: u32,
    /// The public key.
    pub(crate) key: KemPublicKey,
    /// The identity key's signature over the serialized public key.
    pub(crate) signature: [u8; SIGNATURE_LEN],
}

/// Every field of a prekey bundle, as the key newtypes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BundleParts {
    /// The device's registration id.
    pub(crate) registration_id: u32,
    /// The device the bundle belongs to.
    pub(crate) device_id: DeviceId,
    /// The one-time prekey, if the bundle carries one.
    pub(crate) one_time: Option<OneTimePart>,
    /// The signed prekey.
    pub(crate) signed: SignedPart,
    /// The Kyber prekey.
    pub(crate) kyber: KyberPart,
    /// The identity key.
    pub(crate) identity: IdentityPublicKey,
}

/// libsignal's prekey bundle behind a field private to the key adapter. Built
/// only by [`build`]; no method returns a libsignal value.
#[derive(Clone)]
pub(crate) struct SignalPreKeyBundle(pub(super) PreKeyBundle);

impl SignalPreKeyBundle {
    /// Whether the bundle carries a one-time prekey.
    pub(crate) fn has_one_time_prekey(&self) -> bool {
        matches!(self.0.pre_key_id(), Ok(Some(_)))
    }
}

/// Builds libsignal's bundle from `parts`.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal refuses a value, which parts built
/// from the newtypes never cause.
pub(crate) fn build(parts: &BundleParts) -> Result<SignalPreKeyBundle, CryptoError> {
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
        IdentityKey::new(
            parts
                .identity
                .curve_key()
                .to_libsignal_key()
                .map_err(internal)?,
        ),
    )
    .map(SignalPreKeyBundle)
    .map_err(internal)
}

/// Reads every field of `bundle` through the canonical parsers.
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal cannot read its own bundle or a key
/// in it is not canonical, which a bundle built by [`build`] never is.
pub(crate) fn read(bundle: &SignalPreKeyBundle) -> Result<BundleParts, CryptoError> {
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
        _ => return Err(CryptoError::Internal),
    };
    let device = u8::try_from(u32::from(bundle.device_id().map_err(internal)?))
        .map_err(|_| CryptoError::Internal)?;
    let signed_key = bundle.signed_pre_key_public().map_err(internal)?;
    let identity_key = bundle.identity_key().map_err(internal)?;
    Ok(BundleParts {
        registration_id: bundle.registration_id().map_err(internal)?,
        device_id: DeviceId::new(device).map_err(|_| CryptoError::Internal)?,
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
        identity: IdentityPublicKey::from_curve_key(
            CurvePublicKey::from_libsignal_key(identity_key.public_key()).map_err(internal)?,
        ),
    })
}
