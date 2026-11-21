// SPDX-License-Identifier: AGPL-3.0-only
//! The session store and the refusals of the plain `encrypt` and `decrypt`
//! (ADR 0011 section 2.6, rules I1 and V5), and the refusal of `encrypt` on a
//! session that holds no record yet.
//!
//! Every session knows the key of its remote device, so a session-starting
//! message may leave it only with the CB1 binding and may enter it only through
//! `bind`. The plain calls therefore refuse both, for every session: there is no
//! constructor that names a remote device by account and device id only, and no
//! form of the store that opts out. The refusal sits in the session itself, not
//! in a caller, so a new caller cannot go around it.

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessage, InMemSessionStore, ProtocolAddress, SessionRecord, SessionStore,
    SignalProtocolError,
};

use super::{Session, floor};
use crate::error::{CryptoError, internal, session_below_floor};
use crate::ready::run_ready;

/// The libsignal session store of a [`Session`].
///
/// It writes a record only if its current state meets the session floor
/// (`session::floor`). It has no `Clone` and no `Copy`, so a store belongs to
/// one session until the session module moves it whole.
pub(super) struct GuardedSessions {
    store: InMemSessionStore,
}

impl GuardedSessions {
    /// An empty store.
    pub(super) fn new() -> Self {
        Self {
            store: InMemSessionStore::new(),
        }
    }
}

/// The store the libsignal calls of the session use; every call goes to the
/// in-memory store.
#[async_trait(?Send)]
impl SessionStore for GuardedSessions {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        self.store.load_session(address).await
    }

    /// Writes `record`, unless its current state is below the session floor
    /// (`session::floor`): then nothing is written and the error is the one
    /// `map_protocol_error` reads as `CryptoError::SessionBelowFloor`.
    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        if !floor::meets(record) {
            return Err(session_below_floor());
        }
        self.store.store_session(address, record).await
    }
}

impl Session {
    /// The state checks of the plain `encrypt`, on one load of the record for
    /// the remote device. Nothing is encrypted and nothing changes on a refusal.
    ///
    /// A session with no record (accepted from a device, no first message bound
    /// into it yet) has no state to seal with, so it is not send-ready (ADR 0021
    /// section 2.5; ADR 0011 section 2.6, R4): `SessionNotSendReady`, the class
    /// the sdk send rule gives the same session. A record whose current state is
    /// still session-starting needs the CB1 binding (rule I1):
    /// `BindingRequired`. libsignal sets the pending Kyber ciphertext when it
    /// starts a state and clears it when the state decrypts a reply.
    pub(super) fn refuse_unless_sealable(&self) -> Result<(), CryptoError> {
        let Some(record) =
            run_ready(self.sessions.load_session(&self.remote))?.map_err(internal)?
        else {
            return Err(CryptoError::SessionNotSendReady);
        };
        if record.get_kyber_ciphertext().map_err(internal)?.is_some() {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }

    /// V5 for the plain `decrypt`: refuses a `PreKeySignalMessage` before
    /// anything is decrypted.
    pub(super) fn refuse_unbound_prekey(message: &CiphertextMessage) -> Result<(), CryptoError> {
        if matches!(message, CiphertextMessage::PreKeySignalMessage(_)) {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }
}
