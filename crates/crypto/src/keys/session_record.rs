// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's session record behind a private field (ADR 0001 section 2.9).
//!
//! The record is read only in its one canonical encoding, and every key it
//! holds leaves the adapter through the canonical parser of [`super::curve`],
//! never as libsignal's key or as raw bytes. The usability requirements a
//! session rule asks for are named here; the session module chooses them.

use std::time::SystemTime;

use libsignal_protocol::{SessionRecord, SessionUsabilityRequirements, SignalProtocolError};
use zeroize::Zeroizing;

use super::CurvePublicKey;
use crate::error::{CryptoError, IdentityKeyError, internal};
use crate::identity::IdentityPublicKey;

/// A current state established with PQXDH that carries the SPQR state (ADR
/// 0012 section 10.5).
pub(crate) const PQXDH_AND_SPQR: SessionUsabilityRequirements =
    SessionUsabilityRequirements::EstablishedWithPqxdh.union(SessionUsabilityRequirements::Spqr);

/// A current state younger than libsignal's limit for an unanswered start.
pub(crate) const NOT_STALE: SessionUsabilityRequirements = SessionUsabilityRequirements::NotStale;

/// What a session rule reads of the sender chain of a record's current state.
pub(crate) trait SenderChain {
    /// Whether the current state has a sender chain that meets `requirements`
    /// at `now`; `false` when there is no current state.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal cannot read the state.
    fn usable_sender_chain(
        &self,
        now: SystemTime,
        requirements: SessionUsabilityRequirements,
    ) -> Result<bool, CryptoError>;
}

/// The record libsignal hands a session store, read the same way.
impl SenderChain for SessionRecord {
    fn usable_sender_chain(
        &self,
        now: SystemTime,
        requirements: SessionUsabilityRequirements,
    ) -> Result<bool, CryptoError> {
        self.has_usable_sender_chain(now, requirements)
            .map_err(internal)
    }
}

/// A libsignal session record in canonical encoding.
///
/// Holds ratchet secrets that libsignal does not wipe on drop (ADR 0001
/// section 3). No `Debug`, `Clone` or `Serialize`; no method returns a
/// libsignal value, and only the session store of the adapter reaches the
/// field.
pub(crate) struct SignalSessionRecord(pub(super) SessionRecord);

/// Stored bytes that are not one libsignal session record in its canonical
/// encoding. Carries no record bytes; every caller maps it to its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NonCanonicalRecord;

/// A read of the current state: `None` when the record has none, and a key
/// libsignal cannot read for any other failure.
fn of_current_state<T>(
    read: Result<T, SignalProtocolError>,
) -> Result<Option<T>, IdentityKeyError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(SignalProtocolError::SessionNotFound(_)) => Ok(None),
        Err(_) => Err(IdentityKeyError::NotACurvePoint),
    }
}

impl SignalSessionRecord {
    /// Reads `serialized` as a session record and refuses it unless its
    /// re-serialization gives back the same bytes.
    ///
    /// # Errors
    ///
    /// [`NonCanonicalRecord`] if libsignal cannot read the bytes or writes
    /// them back differently.
    pub(crate) fn from_serialized(serialized: &[u8]) -> Result<Self, NonCanonicalRecord> {
        let record = SessionRecord::deserialize(serialized).map_err(|_| NonCanonicalRecord)?;
        let again = Zeroizing::new(record.serialize().map_err(|_| NonCanonicalRecord)?);
        if again.as_slice() != serialized {
            return Err(NonCanonicalRecord);
        }
        Ok(Self(record))
    }

    /// The serialized record, wiped on drop.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal cannot write it.
    pub(crate) fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.serialize().map(Zeroizing::new).map_err(internal)
    }

    /// Whether the current state still carries the Kyber ciphertext of its
    /// start: libsignal sets it when it starts a state and clears it when the
    /// state decrypts a reply.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the record has no current state.
    pub(crate) fn has_pending_kyber_ciphertext(&self) -> Result<bool, CryptoError> {
        self.0
            .get_kyber_ciphertext()
            .map(|ciphertext| ciphertext.is_some())
            .map_err(internal)
    }

    /// The base key the initiator of the current state sent, through the
    /// canonical parser; `None` when the record has no current state.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] if the stored key is not in canonical form.
    pub(crate) fn alice_base_key(&self) -> Result<Option<CurvePublicKey>, IdentityKeyError> {
        of_current_state(self.0.alice_base_key())?
            .map(CurvePublicKey::from_serialized)
            .transpose()
    }

    /// This device's identity key in the current state, through the
    /// canonical parser; `None` when the record has no current state.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] if the stored key cannot be read or is not in
    /// canonical form.
    pub(crate) fn local_identity_key(&self) -> Result<Option<IdentityPublicKey>, IdentityKeyError> {
        of_current_state(self.0.local_identity_key_bytes())?
            .map(|bytes| IdentityPublicKey::from_serialized(&bytes))
            .transpose()
    }

    /// The peer's identity key in the current state, through the canonical
    /// parser; `None` when the record has no current state or names no peer
    /// key.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] if the stored key cannot be read or is not in
    /// canonical form.
    pub(crate) fn remote_identity_key(
        &self,
    ) -> Result<Option<IdentityPublicKey>, IdentityKeyError> {
        of_current_state(self.0.remote_identity_key_bytes())?
            .flatten()
            .map(|bytes| IdentityPublicKey::from_serialized(&bytes))
            .transpose()
    }

    /// Moves the current state to the archived states, for tests of a record
    /// with no current state.
    #[cfg(test)]
    pub(crate) fn archive_current_state(&mut self) -> Result<(), CryptoError> {
        self.0.archive_current_state().map_err(internal)
    }
}

impl SenderChain for SignalSessionRecord {
    fn usable_sender_chain(
        &self,
        now: SystemTime,
        requirements: SessionUsabilityRequirements,
    ) -> Result<bool, CryptoError> {
        self.0.usable_sender_chain(now, requirements)
    }
}
