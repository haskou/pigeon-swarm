// SPDX-License-Identifier: AGPL-3.0-only
//! Which sessions the plain `encrypt` and `decrypt` guard (ADR 0011 section
//! 2.6, rules I1 and V5), and the two constructors that opt out.
//!
//! A device-bound session knows the key of its remote device, so a
//! session-starting message may leave it only with the CB1 binding and may enter
//! it only through `bind`. The plain calls therefore refuse both; the two
//! account-only constructors have no device key and are exempt until the
//! removal slice of PS-438.
//!
//! The exemption is held by visibility, not by a scan (PS-758, guard
//! replacement plan row C16): the account-only form is a variant of the
//! private `Form`, kept in a private field of [`GuardedSessions`] (the session
//! store itself, so it cannot be swapped away from its store), and the only
//! function that makes it,
//! `Session::opted_out_of_the_guard`, is private to this file. Its only callers
//! are the two constructors defined here, `accept_account_only` and
//! `initiate_account_only`, which `Session::accept` and
//! `Session::initiate_with_registration_id` forward to. No other module of the
//! crate can name the form, read it, change it or swap it away from its store,
//! so a third opt-out needs an edit of this file.

use std::sync::Arc;

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessage, InMemSessionStore, ProtocolAddress, SessionRecord, SessionStore,
    SignalProtocolError,
};

use super::{Session, floor};
use crate::account::AccountId;
use crate::address::protocol_address;
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::error::{CryptoError, internal, session_below_floor};
use crate::identity::IdentityPrivateKey;
use crate::prekeys::{PrivatePrekeys, PublicBundle};
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;

/// The libsignal session store of a [`Session`] together with how the session
/// names its remote device.
///
/// Device-bound is the default of every constructor
/// ([`GuardedSessions::device_bound`]), so a constructor added later enforces
/// CB1 until someone chooses otherwise. Only the two account-only constructors
/// of this file opt out: they have no device key to sign a binding with. The
/// linking provisioning is device-bound like every other first message
/// (`session::linking`, ADR 0025 §2.8.1).
///
/// The form lives **inside the store, behind private fields**, not beside it
/// in `Session`: code of the session module can move a whole store (and the form
/// with it) from one session to another, but cannot read the form, change it or
/// swap it alone. The form belongs to the store, not to a record: the
/// `store_session` call can copy a record into another store (the first-message
/// code does), and that store keeps its own form. `GuardedSessions` has no
/// `Clone` and no `Copy`.
pub(super) struct GuardedSessions {
    store: InMemSessionStore,
    form: Form,
}

/// The two forms of addressing; private, so only this file names them.
enum Form {
    /// Account and device id only; no binding is possible.
    AccountOnly,
    /// The session knows the device key. A session-starting message is sealed
    /// only through `Session::session_binding` and opened only through
    /// `first_message::UnboundFirstMessage`.
    DeviceBound,
}

impl GuardedSessions {
    /// An empty store of a session that enforces CB1: the default of every
    /// constructor.
    pub(super) fn device_bound() -> Self {
        Self {
            store: InMemSessionStore::new(),
            form: Form::DeviceBound,
        }
    }

    /// Whether the plain `encrypt` and `decrypt` enforce CB1.
    const fn is_device_bound(&self) -> bool {
        matches!(self.form, Form::DeviceBound)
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
    /// The responder side of [`Session::accept`], account-only (see
    /// [`GuardedSessions`]). `Session::accept` carries the documentation.
    pub(super) fn accept_account_only(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        remote_account: &AccountId,
        remote_device: DeviceId,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote = protocol_address(remote_account, remote_device)?;
        let session = Self::accept_at(own, prekeys, remote, clock)?;
        Ok(session.opted_out_of_the_guard())
    }

    /// The initiator side of [`Session::initiate_with_registration_id`],
    /// account-only (see [`GuardedSessions`]). `Session::initiate_with_registration_id`
    /// carries the documentation.
    pub(super) fn initiate_account_only(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote_account: &AccountId,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote_address = protocol_address(remote_account, remote.device_id())?;
        let session = Self::initiate_at(
            own,
            own_device_id,
            registration_id,
            remote_account,
            remote_address,
            remote,
            clock,
        )?;
        Ok(session.opted_out_of_the_guard())
    }

    /// This session as an account-only one (see [`GuardedSessions`]). Private to
    /// this file: only the two constructors above call it.
    const fn opted_out_of_the_guard(mut self) -> Self {
        self.sessions.form = Form::AccountOnly;
        self
    }

    /// I1 for the plain `encrypt`: refuses when this device-bound session's
    /// current state is still session-starting.
    pub(super) fn refuse_unbound_start(&self) -> Result<(), CryptoError> {
        if self.sessions.is_device_bound() && self.is_session_starting()? {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }

    /// V5 for the plain `decrypt`: refuses a `PreKeySignalMessage` on a
    /// device-bound session, before anything is decrypted.
    pub(super) fn refuse_unbound_prekey(
        &self,
        message: &CiphertextMessage,
    ) -> Result<(), CryptoError> {
        if self.sessions.is_device_bound()
            && matches!(message, CiphertextMessage::PreKeySignalMessage(_))
        {
            return Err(CryptoError::BindingRequired);
        }
        Ok(())
    }

    /// Whether the current state of the record for the remote device is
    /// session-starting: libsignal sets the pending Kyber ciphertext when it
    /// starts a state and clears it when the state decrypts a reply (rule I1).
    /// A session with no record is not.
    fn is_session_starting(&self) -> Result<bool, CryptoError> {
        let Some(record) =
            run_ready(self.sessions.load_session(&self.remote))?.map_err(internal)?
        else {
            return Ok(false);
        };
        Ok(record.get_kyber_ciphertext().map_err(internal)?.is_some())
    }
}
