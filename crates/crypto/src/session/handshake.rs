// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake steps of a [`Session`] once the remote address is fixed:
//! the initiator (PQXDH, `initiate_at`), shared by the device-bound
//! constructors, and the responder (`accept_at`), which only the open of a
//! first message runs. The callers fix both addresses and the expected
//! remote identity key from verified state.

use std::sync::Arc;

use super::provenance::Provenance;
use super::record::StoredSnapshot;
use super::{GuardedSessions, Session};
use crate::address::AccountAddresses;
use crate::clock::Clock;
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::keys::session_cipher;
use crate::keys::session_store::{
    SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys, SignalAddress,
};
use crate::keys::store::LocalIdentityStore;
use crate::prekeys::{PrivatePrekeys, PublicBundle};
use crate::registration_id::RegistrationId;

impl Session {
    /// The initiator steps once both addresses are fixed. The remote identity
    /// key this session trusts is the one of `remote`, a bundle from verified
    /// state (a `VerifiedDeviceBundle` or a verified linking target).
    pub(super) fn initiate_at(
        own: &IdentityPrivateKey,
        registration_id: RegistrationId,
        local: impl Into<SignalAddress>,
        remote_address: impl Into<SignalAddress>,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let mut session = Self::empty(
            own,
            registration_id.get(),
            local,
            remote_address,
            *remote.identity_key(),
            clock,
        );
        session.process_bundle(remote)?;
        Ok(session)
    }

    /// Runs libsignal's initiator step on this session's record: a new state,
    /// current from now on, with the old current state archived in the record.
    pub(super) fn process_bundle(&mut self, remote: &PublicBundle) -> Result<(), CryptoError> {
        let now = self.clock.now();
        session_cipher::start_from_bundle(
            &self.remote,
            &self.local,
            &mut self.sessions,
            &mut self.identity,
            remote,
            now,
        )
    }

    /// The responder steps once both addresses are fixed: the one-time and
    /// the signed prekeys copied into the session's stores. `expected` is the
    /// identity key the remote address must present (`keys::store`).
    pub(super) fn accept_at(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        local: impl Into<SignalAddress>,
        remote: impl Into<SignalAddress>,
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
            secret.save_to(&mut session.pre_keys)?;
        }
        // The current signed prekey and, during its grace period, the retired
        // one: a first message names the one of the bundle it answers (ADR 0014
        // section 2.6.1).
        for (signed, _) in prekeys.held_static_pairs() {
            signed.save_to(&mut session.signed_pre_keys)?;
        }
        Ok(session)
    }

    /// A session with empty stores, the local identity loaded and `expected`
    /// as the identity key the remote address must present.
    pub(super) fn empty(
        own: &IdentityPrivateKey,
        registration_id: u32,
        local: impl Into<SignalAddress>,
        remote: impl Into<SignalAddress>,
        expected: IdentityPublicKey,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let remote = remote.into();
        Self {
            local: local.into(),
            identity: LocalIdentityStore::new(
                own.duplicate(),
                registration_id,
                remote.clone(),
                expected,
                &AccountAddresses,
            ),
            remote,
            clock,
            sessions: GuardedSessions::new(),
            pre_keys: SessionPreKeys::default(),
            signed_pre_keys: SessionSignedPreKeys::default(),
            kyber_pre_keys: SessionKyberPreKeys::default(),
            initiation: None,
            // Fail closed: only a verified start, a confirmation or a stored
            // byte makes a session send-ready (`provenance`).
            provenance: Provenance::bound_not_confirmed(),
            stored_snapshot: StoredSnapshot::none(),
        }
    }
}
