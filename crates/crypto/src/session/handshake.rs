// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake steps of a [`Session`] once the remote address is fixed:
//! the initiator (PQXDH, `initiate_at`) and the responder (`accept_at`),
//! shared by the account-addressed and the device-bound constructors.

use std::sync::Arc;

use libsignal_protocol::{
    InMemKyberPreKeyStore, InMemPreKeyStore, InMemSessionStore, InMemSignedPreKeyStore,
    KyberPreKeyStore, PreKeyStore, ProtocolAddress, SignedPreKeyStore, process_prekey_bundle,
};

use super::{Addressing, Session, map_protocol_error, protocol_address};
use crate::account::AccountId;
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::error::{CryptoError, internal};
use crate::identity::IdentityPrivateKey;
use crate::identity_store::LocalIdentityStore;
use crate::prekeys::{PrivatePrekeys, PublicBundle};
use crate::random::AbortingRng;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;

impl Session {
    /// The initiator steps once the remote address is fixed.
    pub(super) fn initiate_at(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote_account: &AccountId,
        remote_address: ProtocolAddress,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        if AccountId::of(remote.identity_key()) != *remote_account {
            return Err(CryptoError::UntrustedIdentity);
        }
        let local = protocol_address(&AccountId::of(&own.public_key()?), own_device_id)?;
        let mut rng = AbortingRng;
        let mut session = Self::empty(own, registration_id.get(), local, remote_address, clock);

        let now = session.clock.now();
        run_ready(process_prekey_bundle(
            &session.remote,
            &session.local,
            &mut session.sessions,
            &mut session.identity,
            &remote.bundle,
            now,
            &mut rng,
        ))?
        .map_err(|error| map_protocol_error(&error))?;
        Ok(session)
    }

    /// The responder steps once the remote address is fixed.
    pub(super) fn accept_at(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        remote: ProtocolAddress,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let local = protocol_address(&AccountId::of(&own.public_key()?), prekeys.device_id)?;
        // Borrowed, never moved out: the caller keeps the held set whatever
        // becomes of the first message (card PS-163).
        let PrivatePrekeys {
            registration_id,
            device_id: _,
            one_time,
            signed,
            kyber,
        } = prekeys;
        let mut session = Self::empty(own, *registration_id, local, remote, clock);

        // Every one-time prekey the device holds: the first message names the
        // one it used, or none (ADR 0014 section 2.6, "Without a one-time prekey").
        for secret in one_time {
            let record = secret.to_record()?;
            run_ready(session.pre_keys.save_pre_key(secret.id(), &record))?.map_err(internal)?;
        }
        let signed_record = signed.to_record()?;
        run_ready(
            session
                .signed_pre_keys
                .save_signed_pre_key(signed.id(), &signed_record),
        )?
        .map_err(internal)?;
        let kyber_record = kyber.to_record()?;
        run_ready(
            session
                .kyber_pre_keys
                .save_kyber_pre_key(kyber.id(), &kyber_record),
        )?
        .map_err(internal)?;
        Ok(session)
    }

    /// A session with empty stores and the local identity loaded.
    fn empty(
        own: &IdentityPrivateKey,
        registration_id: u32,
        local: ProtocolAddress,
        remote: ProtocolAddress,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local,
            remote,
            clock,
            identity: LocalIdentityStore::new(own.duplicate(), registration_id),
            sessions: InMemSessionStore::new(),
            pre_keys: InMemPreKeyStore::new(),
            signed_pre_keys: InMemSignedPreKeyStore::new(),
            kyber_pre_keys: InMemKyberPreKeyStore::new(),
            initiation: None,
            // Fail closed: only the account-only constructors opt out.
            addressing: Addressing::DeviceBound,
        }
    }
}
