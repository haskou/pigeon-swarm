// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's session record behind a private field (ADR 0001 section 2.9),
//! and the session floor (ADR 0012 section 10.5).
//!
//! The record is read only in its one canonical encoding, and every key it
//! holds leaves the adapter through the canonical parser of [`crate::curve`],
//! never as libsignal's key or as raw bytes.
//!
//! The floor: every record Pigeon keeps or imports has a current state
//! established with PQXDH and carrying the SPQR state, judged by libsignal's
//! `has_usable_sender_chain` with the crate-private `FLOOR`. One predicate,
//! [`SignalSessionRecord::meets_floor`], two entries: the import of
//! `pigeon-crypto` refuses a record below it, and the guarded session store
//! (`session_store`) never writes one, whoever asks. The flags hold only while
//! libsignal rejects downgrades; a pin bump re-reads both (ADR 0012 section
//! 2.13).

use std::time::SystemTime;

use libsignal_protocol::{SessionRecord, SessionUsabilityRequirements, SignalProtocolError};
use zeroize::Zeroizing;

use crate::curve::CurvePublicKey;
use crate::error::{KeysError, PublicKeyError, internal};

/// What a session state must have to be used: established with PQXDH and with
/// the SPQR state (ADR 0012 section 10.5, Session floor).
pub(crate) const FLOOR: SessionUsabilityRequirements =
    SessionUsabilityRequirements::EstablishedWithPqxdh.union(SessionUsabilityRequirements::Spqr);

/// A current state younger than libsignal's limit for an unanswered start.
const NOT_STALE: SessionUsabilityRequirements = SessionUsabilityRequirements::NotStale;

/// What a rule reads of the sender chain of a record's current state.
pub(crate) trait SenderChain {
    /// Whether the current state has a sender chain that meets `requirements`
    /// at `now`; `false` when there is no current state.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal cannot read the state.
    fn usable_sender_chain(
        &self,
        now: SystemTime,
        requirements: SessionUsabilityRequirements,
    ) -> Result<bool, KeysError>;
}

/// The record libsignal hands a session store, read the same way.
impl SenderChain for SessionRecord {
    fn usable_sender_chain(
        &self,
        now: SystemTime,
        requirements: SessionUsabilityRequirements,
    ) -> Result<bool, KeysError> {
        self.has_usable_sender_chain(now, requirements)
            .map_err(internal)
    }
}

/// Whether the current state of `record` meets [`FLOOR`]. A record with no
/// current state, no sender chain, or a state libsignal cannot read does not.
pub(crate) fn meets_floor(record: &impl SenderChain) -> bool {
    // `now` is read only by the `NotStale` requirement, which the floor does not
    // name, so the epoch is a placeholder that no check reads.
    matches!(
        record.usable_sender_chain(SystemTime::UNIX_EPOCH, FLOOR),
        Ok(true)
    )
}

/// A libsignal session record in canonical encoding.
///
/// Holds ratchet secrets that libsignal does not wipe on drop (ADR 0001
/// section 3). No `Debug`, `Clone` or `Serialize`; no method returns a
/// libsignal value, and only the session store of the adapter reaches the
/// field.
pub struct SignalSessionRecord(pub(crate) SessionRecord);

/// Stored bytes that are not one libsignal session record in its canonical
/// encoding. Carries no record bytes; every caller maps it to its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonCanonicalRecord;

/// A read of the current state: `None` when the record has none, and a key
/// libsignal cannot read for any other failure.
fn of_current_state<T>(read: Result<T, SignalProtocolError>) -> Result<Option<T>, PublicKeyError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(SignalProtocolError::SessionNotFound(_)) => Ok(None),
        Err(_) => Err(PublicKeyError::NotACurvePoint),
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
    pub fn from_serialized(serialized: &[u8]) -> Result<Self, NonCanonicalRecord> {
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
    /// [`KeysError::Internal`] if libsignal cannot write it.
    pub fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, KeysError> {
        self.0.serialize().map(Zeroizing::new).map_err(internal)
    }

    /// Whether the current state still carries the Kyber ciphertext of its
    /// start: libsignal sets it when it starts a state and clears it when the
    /// state decrypts a reply.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if the record has no current state.
    pub fn has_pending_kyber_ciphertext(&self) -> Result<bool, KeysError> {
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
    /// [`PublicKeyError`] if the stored key is not in canonical form.
    pub fn alice_base_key(&self) -> Result<Option<CurvePublicKey>, PublicKeyError> {
        of_current_state(self.0.alice_base_key())?
            .map(CurvePublicKey::from_serialized)
            .transpose()
    }

    /// This device's identity key in the current state, as its curve key
    /// through the canonical parser; `None` when the record has no current
    /// state.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError`] if the stored key cannot be read or is not in
    /// canonical form.
    pub fn local_identity_key(&self) -> Result<Option<CurvePublicKey>, PublicKeyError> {
        of_current_state(self.0.local_identity_key_bytes())?
            .map(|bytes| CurvePublicKey::from_serialized(&bytes))
            .transpose()
    }

    /// The peer's identity key in the current state, as its curve key through
    /// the canonical parser; `None` when the record has no current state or
    /// names no peer key.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError`] if the stored key cannot be read or is not in
    /// canonical form.
    pub fn remote_identity_key(&self) -> Result<Option<CurvePublicKey>, PublicKeyError> {
        of_current_state(self.0.remote_identity_key_bytes())?
            .flatten()
            .map(|bytes| CurvePublicKey::from_serialized(&bytes))
            .transpose()
    }

    /// Whether the current state meets the session floor (module
    /// documentation): the one predicate of the import and of the store gate.
    #[must_use]
    pub fn meets_floor(&self) -> bool {
        meets_floor(&self.0)
    }

    /// Whether the current state has a sender chain younger than libsignal's
    /// limit for an unanswered start at `now`; `false` when there is no
    /// current state.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal cannot read the state.
    pub fn has_fresh_sender_chain(&self, now: SystemTime) -> Result<bool, KeysError> {
        self.0.usable_sender_chain(now, NOT_STALE)
    }

    /// Moves the current state to the archived states, for tests of a record
    /// with no current state.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal cannot archive the state.
    #[cfg(any(test, feature = "test-support"))]
    pub fn archive_current_state(&mut self) -> Result<(), KeysError> {
        self.0.archive_current_state().map_err(internal)
    }
}
