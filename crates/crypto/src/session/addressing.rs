// SPDX-License-Identifier: AGPL-3.0-only
//! Which sessions the plain `encrypt` and `decrypt` guard (ADR 0011 section
//! 2.6, rules I1 and V5; card PS-482).
//!
//! A device-bound session knows the key of its remote device, so a
//! session-starting message may leave it only with the CB1 binding and may enter
//! it only through `bind`. The plain calls therefore refuse both; the two
//! account-only constructors have no device key and are exempt until the
//! removal slice of PS-438.

use libsignal_protocol::{CiphertextMessage, SessionStore};

use super::Session;
use crate::error::{CryptoError, internal};
use crate::ready::run_ready;

/// How a session names its remote device.
///
/// `DeviceBound` is the default of every constructor, so a constructor added
/// later enforces CB1 until someone chooses otherwise. Only the two
/// account-only constructors opt out: they have no device key to sign a binding
/// with, and the linking flow opens its provisioning message (a
/// `PreKeySignalMessage` to a temporary identity) through one of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Addressing {
    /// Account and device id only; no binding is possible.
    AccountOnly,
    /// The session knows the device key. A session-starting message is sealed
    /// only through `Session::session_binding` and opened only through
    /// `first_message::UnboundFirstMessage`.
    DeviceBound,
}

impl Session {
    /// This session as an account-only one (see [`Addressing`]).
    pub(super) const fn account_only(mut self) -> Self {
        self.addressing = Addressing::AccountOnly;
        self
    }

    /// I1 for the plain `encrypt`: refuses when this device-bound session's
    /// current state is still session-starting.
    pub(super) fn refuse_unbound_start(&self) -> Result<(), CryptoError> {
        if self.addressing == Addressing::DeviceBound && self.is_session_starting()? {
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
        if self.addressing == Addressing::DeviceBound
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
