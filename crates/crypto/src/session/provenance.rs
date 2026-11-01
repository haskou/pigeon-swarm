// SPDX-License-Identifier: AGPL-3.0-only
//! The provenance of a session (ADR 0011 section 2.6, R2 and R3; ADR 0021
//! section 2.5): how the states of its record were made, which decides whether
//! a secret may be sent on it.
//!
//! The value lives behind the private field of `Provenance`, so code of the
//! session module can move it but can reach send-ready only through the
//! constructors of this file: each takes the proof it stands for, a verified
//! bundle, a verified linking target or a stored byte. The same visibility
//! pattern holds the addressing form (`addressing.rs`, PS-758).

use libsignal_protocol::SessionStore;

use super::Session;
use super::record::SessionRecordError;
use crate::account::AccountId;
use crate::address::device_address;
use crate::device_bundle::VerifiedDeviceBundle;
use crate::error::{CryptoError, internal};
use crate::identity::IdentityPublicKey;
use crate::identity_records::device_list::RemoteDevice;
use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use crate::ready::run_ready;

/// The stored byte of [`SessionProvenance::BoundNotConfirmed`] (ADR 0011
/// section 2.6, R2).
const BOUND_NOT_CONFIRMED_BYTE: u8 = 0x01;

/// The stored byte of [`SessionProvenance::SendReady`] (ADR 0011 section 2.6,
/// R2).
const SEND_READY_BYTE: u8 = 0x02;

/// How the record of a session was made (ADR 0011 section 2.6, R2). A closed
/// list: a record with any other byte is refused on import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionProvenance {
    /// `0x01`: made by `bind` and not confirmed by a `DeviceList` fetch (R3); it
    /// may not send a secret yet. Also every session with no state and every
    /// account-only session, which have no byte and never send a secret.
    BoundNotConfirmed,
    /// `0x02`: started here from a verified bundle, or bound and confirmed.
    SendReady,
}

impl SessionProvenance {
    /// The byte this value is stored as.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::BoundNotConfirmed => BOUND_NOT_CONFIRMED_BYTE,
            Self::SendReady => SEND_READY_BYTE,
        }
    }
}

/// The in-memory provenance of one session. See the module documentation for
/// why the value is private.
pub(super) struct Provenance(SessionProvenance);

impl Provenance {
    /// The default of every session: not send-ready, so a constructor added
    /// later fails closed.
    pub(super) const fn bound_not_confirmed() -> Self {
        Self(SessionProvenance::BoundNotConfirmed)
    }

    /// A state started here from `_bundle`, whose signatures were checked for
    /// the active holder of the device id.
    pub(super) const fn started_from_verified_bundle(_bundle: &VerifiedDeviceBundle) -> Self {
        Self(SessionProvenance::SendReady)
    }

    /// A state started here from `_target`, the one verified target without a
    /// `DeviceList` (ADR 0011 section 2.6, "The verified linking target").
    pub(super) const fn started_from_linking_target(_target: &VerifiedLinkingTarget) -> Self {
        Self(SessionProvenance::SendReady)
    }

    /// The provenance a stored byte names, `None` for any byte off the closed
    /// list.
    pub(super) const fn from_record_byte(byte: u8) -> Option<Self> {
        match byte {
            BOUND_NOT_CONFIRMED_BYTE => Some(Self(SessionProvenance::BoundNotConfirmed)),
            SEND_READY_BYTE => Some(Self(SessionProvenance::SendReady)),
            _ => None,
        }
    }

    /// The one rule for a state that `bind` puts into the record of `held`
    /// (ADR 0011 section 2.6, R2): it leaves the byte of the record as it is,
    /// so `0x02` stays `0x02` (same key, same address, already confirmed) and
    /// `0x01` stays `0x01`. A bind on an empty record never calls this and
    /// keeps the `0x01` of [`Provenance::bound_not_confirmed`].
    pub(super) const fn of_state_bound_into(held: &Self) -> Self {
        Self(held.0)
    }

    /// The value.
    pub(super) const fn current(&self) -> SessionProvenance {
        self.0
    }
}

impl Session {
    /// The provenance of this session: `SendReady` for a session started from a
    /// `VerifiedDeviceBundle`, `BoundNotConfirmed` for one `bind` returned on an
    /// empty record or a record that is `0x01`, and the record's byte for an
    /// imported one. A bind on a `0x02` record stays `SendReady` (ADR 0011
    /// section 2.6, R2).
    #[must_use]
    pub const fn provenance(&self) -> SessionProvenance {
        self.provenance.current()
    }

    /// Promotes this session to `0x02` on a confirmation (ADR 0011 section 2.6,
    /// R3): `device` is the verified `DeviceList` entry of this session's remote
    /// device, read from the list the client fetched for this send. The only
    /// promotion of a bound session.
    ///
    /// The entry must name this session's address (account, key and id) and the
    /// identity key of the record's current state must be that account's. A
    /// refusal leaves the session as it was. Choosing a list fresh enough is the
    /// caller's step of R3; this function cannot tell a fetched list from the
    /// list that came with the first message.
    ///
    /// # Errors
    ///
    /// [`SessionRecordError::DeviceMismatch`] if `device` is not this session's
    /// remote device (always for an account-only session);
    /// [`SessionRecordError::NoSessionState`] if the session has no state yet;
    /// [`SessionRecordError::Crypto`] if libsignal fails.
    pub fn confirm_send_ready(&mut self, device: &RemoteDevice) -> Result<(), SessionRecordError> {
        let address = device_address(device.account_id(), device.key(), device.device_id())?;
        if address != self.remote {
            return Err(SessionRecordError::DeviceMismatch);
        }
        let record = run_ready(self.sessions.load_session(&self.remote))
            .map_err(SessionRecordError::Crypto)?
            .map_err(internal)?
            .ok_or(SessionRecordError::NoSessionState)?;
        let identity = record
            .remote_identity_key_bytes()
            .map_err(|_| SessionRecordError::NoSessionState)?
            .ok_or(SessionRecordError::NoSessionState)?;
        let identity = IdentityPublicKey::from_serialized(&identity)
            .map_err(|_| SessionRecordError::DeviceMismatch)?;
        if AccountId::of(&identity) != *device.account_id() {
            return Err(SessionRecordError::DeviceMismatch);
        }
        self.provenance.0 = SessionProvenance::SendReady;
        Ok(())
    }

    /// The gate of the secret exits (ADR 0021 section 2.5, R4): refuses a session
    /// that is not `0x02`.
    pub(crate) const fn refuse_unless_send_ready(&self) -> Result<(), CryptoError> {
        match self.provenance.current() {
            SessionProvenance::SendReady => Ok(()),
            SessionProvenance::BoundNotConfirmed => Err(CryptoError::SessionNotSendReady),
        }
    }
}
