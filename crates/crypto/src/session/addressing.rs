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

use super::Session;
use crate::error::{CryptoError, keys_error};
use pigeon_keys::session_store::{GuardedSessionStore, SessionStores};

impl Session {
    /// The stores of this session for one call of the key adapter. Its session
    /// store writes a record only if its current state meets the session floor
    /// (`session::floor`).
    pub(super) fn stores(&mut self) -> SessionStores<'_> {
        SessionStores {
            local: &self.local,
            remote: &self.remote,
            sessions: &mut self.sessions,
            identity: &mut self.identity,
            pre_keys: &mut self.pre_keys,
            signed_pre_keys: &self.signed_pre_keys,
            kyber_pre_keys: &mut self.kyber_pre_keys,
            rng: &mut self.rng,
        }
    }

    /// The stores of this session with `sessions` in place of its own session
    /// store: the copy a binding seals on or a first message is opened on.
    pub(super) fn stores_with<'a>(
        &'a mut self,
        sessions: &'a mut GuardedSessionStore,
    ) -> SessionStores<'a> {
        SessionStores {
            local: &self.local,
            remote: &self.remote,
            sessions,
            identity: &mut self.identity,
            pre_keys: &mut self.pre_keys,
            signed_pre_keys: &self.signed_pre_keys,
            kyber_pre_keys: &mut self.kyber_pre_keys,
            rng: &mut self.rng,
        }
    }

    /// The state checks of the plain `encrypt`, on one load of the record for
    /// the remote device. Nothing is encrypted and nothing changes on a refusal.
    ///
    /// A session with no record (the responder step ran and no first message
    /// was opened yet) has no state to seal with, so it is not send-ready (ADR
    /// 0021 section 2.5; ADR 0011 section 2.6, R4): `SessionNotSendReady`, the
    /// class the sdk send rule gives the same session. A record whose current
    /// state is still session-starting needs the CB1 binding (rule I1):
    /// `BindingRequired`. libsignal sets the pending Kyber ciphertext when it
    /// starts a state and clears it when the state decrypts a reply.
    pub(super) fn refuse_unless_sealable(&self) -> Result<(), CryptoError> {
        let Some(record) = self
            .sessions
            .load_record(&self.remote)
            .map_err(keys_error)?
        else {
            return Err(CryptoError::SessionNotSendReady);
        };
        if record.has_pending_kyber_ciphertext().map_err(keys_error)? {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }

    /// V5 for the plain `decrypt`: refuses a session-starting message (as
    /// `pigeon_keys::message` reads it) before anything is decrypted.
    pub(super) const fn refuse_unbound_prekey(starts_session: bool) -> Result<(), CryptoError> {
        if starts_session {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }
}
