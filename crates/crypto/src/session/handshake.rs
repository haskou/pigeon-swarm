// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake steps of a [`Session`] once the remote address is fixed:
//! the initiator (PQXDH, `initiate_at`), shared by the device-bound
//! constructors, and the responder (`accept_at`), which only the open of a
//! first message runs. The callers fix both addresses and the expected
//! remote identity key from verified state.

use std::sync::Arc;

use libsignal_protocol::{
    InMemKyberPreKeyStore, InMemPreKeyStore, InMemSignedPreKeyStore, PreKeyStore, ProtocolAddress,
    SignedPreKeyStore, process_prekey_bundle,
};

use super::provenance::Provenance;
use super::record::StoredSnapshot;
use super::{GuardedSessions, Session, map_protocol_error};
use crate::clock::Clock;
use crate::error::{CryptoError, internal};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::keys::store::LocalIdentityStore;
use crate::prekeys::{PrivatePrekeys, PublicBundle};
use crate::random::AbortingRng;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;

impl Session {
    /// The initiator steps once both addresses are fixed. The remote identity
    /// key this session trusts is the one of `remote`, a bundle from verified
    /// state (a `VerifiedDeviceBundle` or a verified linking target).
    pub(super) fn initiate_at(
        own: &IdentityPrivateKey,
        registration_id: RegistrationId,
        local: ProtocolAddress,
        remote_address: ProtocolAddress,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let mut rng = AbortingRng;
        let mut session = Self::empty(
            own,
            registration_id.get(),
            local,
            remote_address,
            *remote.identity_key(),
            clock,
        );
        session.process_bundle(remote, &mut rng)?;
        Ok(session)
    }

    /// Runs libsignal's initiator step on this session's record: a new state,
    /// current from now on, with the old current state archived in the record.
    pub(super) fn process_bundle(
        &mut self,
        remote: &PublicBundle,
        rng: &mut AbortingRng,
    ) -> Result<(), CryptoError> {
        let now = self.clock.now();
        run_ready(process_prekey_bundle(
            &self.remote,
            &self.local,
            &mut self.sessions,
            &mut self.identity,
            &remote.bundle,
            now,
            rng,
        ))?
        .map_err(|error| map_protocol_error(&error))
    }

    /// The responder steps once both addresses are fixed: the one-time and
    /// the signed prekeys copied into the session's stores. `expected` is the
    /// identity key the remote address must present (`keys::store`).
    pub(super) fn accept_at(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        local: ProtocolAddress,
        remote: ProtocolAddress,
        expected: IdentityPublicKey,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        // Borrowed, never moved out: the caller keeps the held set whatever
        // becomes of the first message. The Kyber prekeys stay
        // out of the session's stores: only the checked store of a
        // first-message open holds them (`seen_base_key`).
        let PrivatePrekeys {
            registration_id,
            device_id: _,
            one_time,
            signed: _,
            kyber: _,
            retired: _,
        } = prekeys;
        let mut session = Self::empty(own, *registration_id, local, remote, expected, clock);

        // Every one-time prekey the device holds: the first message names the
        // one it used, or none (ADR 0014 section 2.6, "Without a one-time prekey").
        for secret in one_time {
            let record = secret.to_record()?;
            run_ready(session.pre_keys.save_pre_key(secret.id(), &record))?.map_err(internal)?;
        }
        // The current signed prekey and, during its grace period, the retired
        // one: a first message names the one of the bundle it answers (ADR 0014
        // section 2.6.1).
        for (signed, _) in prekeys.held_static_pairs() {
            let signed_record = signed.to_record()?;
            run_ready(
                session
                    .signed_pre_keys
                    .save_signed_pre_key(signed.id(), &signed_record),
            )?
            .map_err(internal)?;
        }
        Ok(session)
    }

    /// A session with empty stores, the local identity loaded and `expected`
    /// as the identity key the remote address must present.
    pub(super) fn empty(
        own: &IdentityPrivateKey,
        registration_id: u32,
        local: ProtocolAddress,
        remote: ProtocolAddress,
        expected: IdentityPublicKey,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local,
            identity: LocalIdentityStore::new(
                own.duplicate(),
                registration_id,
                remote.clone(),
                expected,
            ),
            remote,
            clock,
            sessions: GuardedSessions::new(),
            pre_keys: InMemPreKeyStore::new(),
            signed_pre_keys: InMemSignedPreKeyStore::new(),
            kyber_pre_keys: InMemKyberPreKeyStore::new(),
            initiation: None,
            // Fail closed: only a verified start, a confirmation or a stored
            // byte makes a session send-ready (`provenance`).
            provenance: Provenance::bound_not_confirmed(),
            stored_snapshot: StoredSnapshot::none(),
        }
    }
}
