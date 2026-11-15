// SPDX-License-Identifier: AGPL-3.0-only
//! The static part of a device bundle, signed by the device authentication
//! key (ADR 0014 section 2.6, card PS-310): [`sign_device_bundle`] for the
//! device, [`VerifiedDeviceBundle::verify`] for the node that stores it and
//! for the client that fetched it, and
//! [`VerifiedDeviceBundle::public_bundle`] to start a session from it with or
//! without a one-time prekey.
//!
//! **Why the device key signs.** The libsignal signatures on the two prekeys
//! are made by the identity key, which a revoked holder of the same device id
//! also has. Signing the bundle with the device key, and verifying it under
//! the key that the verifier's `DeviceList` makes active for the id, stops a
//! node from serving the bundle of a revoked holder under a reused id.
//!
//! The verifier, in the order of ADR 0014 section 2.5:
//!
//! 1. the structure (`pigeon-proto`: exact lengths, device id in 1 to 127 as
//!    received, Kyber type byte `0x0A` of ML-KEM-1024);
//! 2. every key in canonical form: the identity, device, signed prekey
//!    (ADR 0001 section 2.9); the Kyber key is checked for its length and
//!    type byte only;
//! 3. the account (the bundle's account and identity key are the ones of the
//!    [`AccountKeys`] from a verified `IdentityDoc`), then the writer (the
//!    device id and the device key are the active holder's, from the
//!    verifier's `DeviceList`);
//! 4. the device key's `XEdDSA` signature over the layout rebuilt from the
//!    values, then both prekey signatures under the identity key. Every
//!    `XEdDSA` signature must have a canonical scalar (`s < L`), so a bundle
//!    has one encoding.
//!
//! The version floor is the node's (ADR 0014 section 2.9) and comes after the
//! signature (section 2.5 step 5), so a peer without the device key never
//! learns it.

use pigeon_proto::directory::{DeviceBundle, KyberPrekey, OneTimePrekey, SignedPrekey};

use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature};
use crate::error::{CryptoError, DirectoryError};
use crate::identity::IdentityPublicKey;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::RemoteDevice;
use crate::keys::bundle::{self as bundle_keys, BundleParts, KyberPart, OneTimePart, SignedPart};
use crate::keys::{CurvePublicKey, KemPublicKey, SIGNATURE_LEN};
use crate::prekeys::{MAX_PREKEY_ID, PublicBundle};
use crate::signature_gate::{Gated, Slot};

/// Signs the static part of `bundle` (its one-time prekey, if any, is left
/// out: one-time prekeys travel in batches, `crate::prekey_batch`) as
/// `version` of the device's bundle, with the device's authentication key.
/// The account is the signer's own: `own` are the account's keys from its seed
/// ([`RecordSigner::keys`](crate::identity_records::RecordSigner::keys)), never
/// a hash of `bundle`'s identity key alone, which names no account (spec
/// section 3.13.7).
///
/// # Errors
///
/// [`DirectoryError::WrongAccount`] when `bundle`'s identity key is not the
/// identity key of `own`; [`DirectoryError::Internal`] if libsignal cannot
/// read its own bundle or refuses to sign.
pub fn sign_device_bundle(
    device_key: &DeviceAuthKey,
    own: &AccountKeys,
    version: u64,
    bundle: &PublicBundle,
) -> Result<DeviceBundle, DirectoryError> {
    if bundle.identity_key() != own.identity_public_key() {
        return Err(DirectoryError::WrongAccount);
    }
    let device_public = device_key.public_key().map_err(internal)?;
    let mut fields = static_fields(bundle, own, &device_public, version).map_err(internal)?;
    let signature = device_key
        .sign(&fields.signed_message())
        .map_err(internal)?;
    fields.signature = *signature.as_bytes();
    fields.validate()?;
    Ok(fields)
}

/// A `DeviceBundle` whose structure, keys, account, writer and signatures
/// were checked, for one device that a verified `DeviceList` makes active.
/// Public data.
#[derive(Clone)]
pub struct VerifiedDeviceBundle {
    device: RemoteDevice,
    version: u64,
    bundle: PublicBundle,
}

impl VerifiedDeviceBundle {
    /// Verifies `bundle` for the account of `keys` (from a verified
    /// `IdentityDoc`) and the active device `device` (from the verifier's
    /// verified `DeviceList`: `VerifiedDeviceList::active_device` on a
    /// client, `DeviceListJoin::active_device` on a node), in the order of
    /// the module documentation.
    ///
    /// # Errors
    ///
    /// [`DirectoryError::Encoding`] for a structural rule;
    /// [`DirectoryError::InvalidKey`] for a key that is not canonical;
    /// [`DirectoryError::WrongAccount`] for another account or identity key;
    /// [`DirectoryError::DeviceNotActive`] when the bundle names another
    /// device id or another device key than `device`;
    /// [`DirectoryError::InvalidSignature`] when the device signature or a
    /// prekey signature does not verify.
    pub fn verify(
        bundle: &DeviceBundle,
        keys: &AccountKeys,
        device: &RemoteDevice,
    ) -> Result<Self, DirectoryError> {
        Self::verify_with(bundle, keys, device, || Ok(()))
    }

    /// [`Self::verify`] for a node: `slot` is asked after steps 1 to 3 of the
    /// module documentation and right before the first signature of step 4.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify`].
    pub fn verify_gated(
        bundle: &DeviceBundle,
        keys: &AccountKeys,
        device: &RemoteDevice,
        slot: &mut Slot<'_>,
    ) -> Result<Self, Gated<DirectoryError>> {
        Self::verify_with(bundle, keys, device, || slot.before_signature())
    }

    /// The one body of [`Self::verify`] and [`Self::verify_gated`].
    fn verify_with<R: From<DirectoryError>>(
        bundle: &DeviceBundle,
        keys: &AccountKeys,
        device: &RemoteDevice,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<Self, R> {
        bundle.validate().map_err(DirectoryError::from)?;
        let checked = CheckedKeys::of(bundle)?;
        if bundle.account_id != *keys.account_id().as_bytes()
            || device.account_id() != keys.account_id()
            || checked.identity != *keys.identity_public_key()
        {
            return Err(DirectoryError::WrongAccount.into());
        }
        if bundle.device_id != device.device_id().get() || checked.device_key != *device.key() {
            return Err(DirectoryError::DeviceNotActive.into());
        }
        let signature =
            DeviceAuthSignature::from_bytes(&bundle.signature).map_err(|_| invalid_signature())?;
        before_signature()?;
        checked
            .device_key
            .verify(&bundle.signed_message(), &signature)
            .map_err(|_| invalid_signature())?;
        verify_prekey_signature(
            &checked.identity,
            &bundle.signed_prekey.public_key,
            &bundle.signed_prekey.signature,
        )?;
        verify_prekey_signature(
            &checked.identity,
            bundle.kyber_prekey.public_key.as_slice(),
            &bundle.kyber_prekey.signature,
        )?;
        let libsignal_bundle = bundle_keys::build(&BundleParts {
            registration_id: bundle.registration_id,
            device_id: device.device_id(),
            one_time: None,
            signed: SignedPart {
                id: bundle.signed_prekey.id,
                key: checked.signed_prekey,
                signature: bundle.signed_prekey.signature,
            },
            kyber: KyberPart {
                id: bundle.kyber_prekey.id,
                key: checked.kyber_prekey,
                signature: bundle.kyber_prekey.signature,
            },
            identity: checked.identity,
        })
        .map_err(internal)?;
        Ok(Self {
            device: *device,
            version: bundle.version,
            bundle: PublicBundle::new(
                libsignal_bundle,
                checked.identity,
                device.device_id(),
                Some(checked.device_key),
            ),
        })
    }

    /// The device the bundle was verified for.
    #[must_use]
    pub const fn device(&self) -> &RemoteDevice {
        &self.device
    }

    /// The bundle version (the node's floor, ADR 0014 section 2.9).
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// A [`PublicBundle`] to start a session from: this static part with the
    /// one-time prekey the node handed out, or none (ADR 0014 section 2.6,
    /// "Without a one-time prekey"). The one-time prekey is unsigned (ADR 0011
    /// section 2.6, bundle list, point 3); only its form is checked here: the id in
    /// `1..=`[`MAX_PREKEY_ID`] (ADR 0014 section 2.6 rule 4) and the key in
    /// canonical form, so no caller has to repeat the id check. The bundle
    /// keeps the device key it was verified under
    /// ([`PublicBundle::device_key`]), for the caller's information. The
    /// device-bound session does not take this bundle: it takes the
    /// [`VerifiedDeviceBundle`] itself (`Session::initiate_to_device_with_registration_id`), whose
    /// type is the proof of the writer check; this form is for inspection.
    ///
    /// # Errors
    ///
    /// [`DirectoryError::InvalidKey`] for a one-time prekey whose id is outside
    /// `1..=`[`MAX_PREKEY_ID`] or whose key is not canonical;
    /// [`DirectoryError::Internal`] if libsignal refuses the bundle.
    pub fn public_bundle(
        &self,
        one_time_prekey: Option<&OneTimePrekey>,
    ) -> Result<PublicBundle, DirectoryError> {
        let one_time = one_time_prekey
            .map(|prekey| {
                if !(1..=MAX_PREKEY_ID).contains(&prekey.id) {
                    return Err(DirectoryError::InvalidKey);
                }
                CurvePublicKey::from_serialized(&prekey.public_key)
                    .map(|key| OneTimePart { id: prekey.id, key })
                    .map_err(|_| DirectoryError::InvalidKey)
            })
            .transpose()?;
        self.bundle.with_one_time_prekey(one_time).map_err(internal)
    }
}

/// The keys of a bundle in canonical form (step 2), as the types the later
/// steps use.
struct CheckedKeys {
    identity: IdentityPublicKey,
    device_key: DeviceAuthPublicKey,
    signed_prekey: CurvePublicKey,
    kyber_prekey: KemPublicKey,
}

impl CheckedKeys {
    fn of(bundle: &DeviceBundle) -> Result<Self, DirectoryError> {
        Ok(Self {
            identity: IdentityPublicKey::from_serialized(&bundle.identity_public_key)
                .map_err(|_| DirectoryError::InvalidKey)?,
            device_key: DeviceAuthPublicKey::from_serialized(&bundle.device_auth_public_key)
                .map_err(|_| DirectoryError::InvalidKey)?,
            signed_prekey: CurvePublicKey::from_serialized(&bundle.signed_prekey.public_key)
                .map_err(|_| DirectoryError::InvalidKey)?,
            kyber_prekey: KemPublicKey::from_serialized(bundle.kyber_prekey.public_key.as_slice())
                .map_err(|_| DirectoryError::InvalidKey)?,
        })
    }
}

/// The identity's `XEdDSA` signature over a serialized prekey, with the
/// canonical-scalar check that libsignal alone does not make
/// (`CurvePublicKey::verify_xeddsa`).
fn verify_prekey_signature(
    identity: &IdentityPublicKey,
    serialized_prekey: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), DirectoryError> {
    if identity.verify_xeddsa(serialized_prekey, signature) {
        Ok(())
    } else {
        Err(invalid_signature())
    }
}

/// The static fields of `bundle` with an empty signature, for the signer of
/// the account `own`.
fn static_fields(
    bundle: &PublicBundle,
    own: &AccountKeys,
    device_key: &DeviceAuthPublicKey,
    version: u64,
) -> Result<DeviceBundle, CryptoError> {
    let parts = bundle_keys::read(&bundle.bundle)?;
    Ok(DeviceBundle {
        account_id: *own.account_id().as_bytes(),
        device_id: bundle.device_id().get(),
        version,
        registration_id: parts.registration_id,
        identity_public_key: bundle.identity_key().serialize(),
        device_auth_public_key: device_key.serialize(),
        signed_prekey: SignedPrekey {
            id: parts.signed.id,
            public_key: parts.signed.key.serialize(),
            signature: parts.signed.signature,
        },
        kyber_prekey: KyberPrekey {
            id: parts.kyber.id,
            public_key: Box::new(*parts.kyber.key.as_bytes()),
            signature: parts.kyber.signature,
        },
        signature: [0; SIGNATURE_LEN],
    })
}

const fn invalid_signature() -> DirectoryError {
    DirectoryError::InvalidSignature
}

/// A library step failed; the cause is dropped (it may name keys).
fn internal<E>(_cause: E) -> DirectoryError {
    DirectoryError::Internal
}

#[cfg(test)]
mod tests;
