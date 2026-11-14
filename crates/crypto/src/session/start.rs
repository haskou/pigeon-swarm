// SPDX-License-Identifier: AGPL-3.0-only
//! A state started here from a verified bundle (ADR 0011 section 2.6, I1 and R2):
//! a new session with a device, or a new state in the record a session holds.
//! Both make the session `0x02`.

use std::sync::Arc;

use pigeon_proto::directory::OneTimePrekey;

use super::Session;
use super::binding::Initiation;
use super::provenance::Provenance;
use crate::account::AccountId;
use crate::address::{device_address, protocol_address};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_bundle::VerifiedDeviceBundle;
use crate::error::{CryptoError, DirectoryError};
use crate::identity::IdentityPrivateKey;
use crate::identity_records::device_list::RemoteDevice;
use crate::random::AbortingRng;
use crate::registration_id::RegistrationId;

impl Session {
    /// Starts a session with the device `remote` names (PQXDH, initiator
    /// side), bound to that device's key (decision S2, ADR 0011 section 2.6).
    ///
    /// `remote` comes from a verified `DeviceList`
    /// ([`VerifiedDeviceList::active_device`]) and `bundle` from
    /// [`VerifiedDeviceBundle::verify`] for that same device: the type is the
    /// proof that the bundle was signed by the device key that is the active
    /// holder of the id. A bundle that did not come through that check
    /// (generated here, or read with [`crate::prekeys::PublicBundle::from_bytes`]) carries no
    /// such proof and cannot be passed: the identity key that signed its
    /// prekeys is also held by a revoked device of the same id (ADR 0014
    /// section 2.6, "the client refuses anything else"). The session's
    /// libsignal address includes a hash of the device key, so if the id is
    /// later reused by a new key, this session is never found for the new
    /// device.
    ///
    /// `one_time_prekey` is the one the node handed out, or `None` when its
    /// pool was empty (ADR 0014 section 2.7). `registration_id` is the
    /// device's own (spec §3.2): created once, kept with the device state and
    /// announced in every session the device starts.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidBundle`] if `bundle` was verified for another
    /// device than `remote` (a different id, or the same id under another key:
    /// a bundle that went stale when the list changed) or `one_time_prekey` is
    /// not a canonical key; [`CryptoError::Internal`] otherwise.
    ///
    /// [`VerifiedDeviceList::active_device`]: crate::identity_records::device_list::VerifiedDeviceList::active_device
    /// [`VerifiedDeviceBundle::verify`]: crate::device_bundle::VerifiedDeviceBundle::verify
    pub fn initiate_to_device_with_registration_id(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        if bundle.device() != remote {
            return Err(CryptoError::InvalidBundle);
        }
        let public_bundle = bundle
            .public_bundle(one_time_prekey)
            .map_err(|error| match error {
                DirectoryError::InvalidKey => CryptoError::InvalidBundle,
                _ => CryptoError::Internal,
            })?;
        let remote_address = device_address(remote.account_id(), remote.key(), remote.device_id())?;
        let mut session = Self::initiate_at(
            own,
            own_device_id,
            registration_id,
            remote.account_id(),
            remote_address,
            &public_bundle,
            clock,
        )?;
        session.initiation = Some(Initiation {
            responder: remote.into(),
            own_account: AccountId::of(&own.public_key()?),
            own_device: own_device_id,
        });
        session.provenance = Provenance::started_from_verified_bundle(bundle);
        Ok(session)
    }

    /// Starts a new state from a verified bundle in this session's record, which
    /// keeps its older states (ADR 0011 section 2.6, R1): the send of R4 when the
    /// current state cannot send any more, and the other way to `0x02` that R2
    /// names ("when this client starts a state in that record from a verified
    /// bundle"). A first message still goes through
    /// [`Session::session_binding`].
    ///
    /// `own` and `own_device_id` are this device; `remote`, `bundle` and
    /// `one_time_prekey` are as in
    /// [`Session::initiate_to_device_with_registration_id`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidBundle`] if `bundle` was verified for another device
    /// than `remote`, `remote` is not this session's remote device (always for an
    /// account-only session), the key in `one_time_prekey` is not canonical or
    /// libsignal refuses the bundle; [`CryptoError::UntrustedIdentity`] if the
    /// bundle's identity key is not the account's;
    /// [`CryptoError::InvalidDeviceId`] if `own` and `own_device_id` are not the
    /// local device of this session; [`CryptoError::Internal`] otherwise. The
    /// session is unchanged in each.
    pub fn start_new_state(
        &mut self,
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
    ) -> Result<(), CryptoError> {
        let own_account = AccountId::of(&own.public_key()?);
        if protocol_address(&own_account, own_device_id)? != self.local {
            return Err(CryptoError::InvalidDeviceId);
        }
        if bundle.device() != remote
            || device_address(remote.account_id(), remote.key(), remote.device_id())? != self.remote
        {
            return Err(CryptoError::InvalidBundle);
        }
        let public_bundle = bundle
            .public_bundle(one_time_prekey)
            .map_err(|error| match error {
                DirectoryError::InvalidKey => CryptoError::InvalidBundle,
                _ => CryptoError::Internal,
            })?;
        if AccountId::of(public_bundle.identity_key()) != *remote.account_id() {
            return Err(CryptoError::UntrustedIdentity);
        }
        let mut rng = AbortingRng;
        self.process_bundle(&public_bundle, &mut rng)?;
        self.initiation = Some(Initiation {
            responder: remote.into(),
            own_account,
            own_device: own_device_id,
        });
        self.provenance = Provenance::started_from_verified_bundle(bundle);
        Ok(())
    }
}
