// SPDX-License-Identifier: AGPL-3.0-only
//! The verified linking target (ADR 0025 §2.8.1, amending ADR 0011 §2.6): the
//! remote device a provisioning session starts from, which has no `DeviceList`.
//!
//! CB1 rule I1 binds only a session started from a verified remote device, which otherwise comes
//! from a verified `DeviceList`. The temporary device has none, so its target is built **only**
//! from a [`VerifiedLinkingBundle`]: the temporary id, device id
//! [`LINKING_DEVICE_ID`](super::verified::LINKING_DEVICE_ID), the temporary device key, the
//! registration id and both prekeys. There is no other constructor and no field is public, so no
//! code can name a target without the three signature checks having passed on the same bytes. The
//! session start itself (one send, no one-time prekey, memory only) is
//! `session::linking::ProvisioningSession::start`.

use super::error::{LinkingBundleError, internal};
use super::temporary_id::LinkingTemporaryId;
use super::verified::VerifiedLinkingBundle;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::prekeys::PublicBundle;
use pigeon_keys::bundle::{self as bundle_keys, BundleParts, KyberPart, SignedPart};

/// The temporary device that an existing device provisions. Public data.
#[derive(Clone)]
pub struct VerifiedLinkingTarget {
    temporary_id: LinkingTemporaryId,
    device_id: DeviceId,
    device_key: DeviceAuthPublicKey,
    public_bundle: PublicBundle,
}

impl VerifiedLinkingTarget {
    /// Builds the target from the witness of the checked bundle. The prekey
    /// bundle has no one-time prekey: libsignal accepts that, and the new
    /// device accepts at most one provisioning (ADR 0025 §2.8.1).
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::Internal`] if libsignal refuses the bundle, which
    /// a verified bundle never causes.
    pub fn from_verified_bundle(
        bundle: &VerifiedLinkingBundle,
    ) -> Result<Self, LinkingBundleError> {
        let device_id = bundle.device_id();
        let parts = bundle.prekey_parts();
        let identity = *bundle.identity_public_key();
        let libsignal_bundle = bundle_keys::build(&BundleParts {
            registration_id: bundle.registration_id().get(),
            device_id,
            one_time: None,
            signed: SignedPart {
                id: parts.fields.signed_prekey_id,
                key: *parts.signed_prekey,
                signature: parts.fields.signed_prekey_signature,
            },
            kyber: KyberPart {
                id: parts.fields.kyber_prekey_id,
                key: parts.kyber_prekey.clone(),
                signature: parts.fields.kyber_prekey_signature,
            },
            identity: *identity.curve_key(),
        })
        .map_err(internal)?;
        let device_key = *bundle.device_auth_public_key();
        Ok(Self {
            temporary_id: *bundle.temporary_id(),
            device_id,
            device_key,
            public_bundle: PublicBundle::new(
                libsignal_bundle,
                identity,
                device_id,
                Some(device_key),
            ),
        })
    }

    /// The temporary id of the linking identity (never an `AccountId`).
    #[must_use]
    pub const fn temporary_id(&self) -> &LinkingTemporaryId {
        &self.temporary_id
    }

    /// The temporary device id, always
    /// [`LINKING_DEVICE_ID`](super::verified::LINKING_DEVICE_ID).
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The temporary device authentication public key: the responder key of the
    /// CB1 binding.
    #[must_use]
    pub const fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    /// The prekey bundle (no one-time prekey) to start the session from.
    /// Crate-private: the only session that starts from it is
    /// `session::linking::ProvisioningSession::start`, which binds the session
    /// to this target (CB1 rule I1 as amended by ADR 0025 §2.8.1). A public
    /// bundle would let a caller start an unbound account-only session to the
    /// temporary identity instead.
    #[must_use]
    pub(crate) const fn public_bundle(&self) -> &PublicBundle {
        &self.public_bundle
    }
}
