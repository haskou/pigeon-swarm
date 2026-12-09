// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's session messages behind private fields: a session-starting
//! message and the ciphertext a session sealed. Every key inside them is read
//! through the canonical parser.

use libsignal_protocol::{CiphertextMessage, PreKeySignalMessage};

use super::CurvePublicKey;
use crate::error::{CryptoError, IdentityKeyError};
use crate::framing;
use crate::identity::IdentityPublicKey;

/// The base key of `message`, validated (ADR 0001 section 2.9 \[A2\]).
fn base_key(message: &PreKeySignalMessage) -> Result<CurvePublicKey, IdentityKeyError> {
    CurvePublicKey::from_libsignal_key(message.base_key())
}

/// Whether `message`, as `framing` parsed it, is a session-starting message.
pub(crate) const fn starts_session(message: &CiphertextMessage) -> bool {
    matches!(message, CiphertextMessage::PreKeySignalMessage(_))
}

/// A session-starting message (libsignal's `PreKeySignalMessage`). No method
/// returns a libsignal value.
pub(crate) struct SignalPreKeyMessage(PreKeySignalMessage);

impl SignalPreKeyMessage {
    /// The session-starting message `message` is, as `framing` parsed it;
    /// `None` for a ratchet message.
    pub(crate) fn of(message: CiphertextMessage) -> Option<Self> {
        match message {
            CiphertextMessage::PreKeySignalMessage(message) => Some(Self(message)),
            _ => None,
        }
    }

    /// The one-time prekey id the sender wrote, not authenticated; `None` when
    /// the sender used none.
    pub(crate) fn pre_key_id(&self) -> Option<u32> {
        self.0.pre_key_id().map(u32::from)
    }

    /// The sender's identity key, validated.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] if the key is not canonical.
    pub(crate) fn identity_key(&self) -> Result<IdentityPublicKey, IdentityKeyError> {
        CurvePublicKey::from_libsignal_key(self.0.identity_key().public_key())
            .map(IdentityPublicKey::from_curve_key)
    }

    /// The base key, validated.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] if the key is not canonical.
    pub(crate) fn base_key(&self) -> Result<CurvePublicKey, IdentityKeyError> {
        base_key(&self.0)
    }

    /// The registration id the sender announced.
    #[cfg(test)]
    pub(crate) fn registration_id(&self) -> u32 {
        self.0.registration_id()
    }

    /// The base key exactly as the message carries it.
    #[cfg(test)]
    pub(crate) fn wire_base_key(&self) -> Vec<u8> {
        super::test_support::base_key_bytes(&self.0)
    }
}

/// A ciphertext libsignal sealed for a session. No method returns a libsignal
/// value; only the encrypt wrapper of the adapter builds it.
pub(crate) struct SignalCiphertext(pub(super) CiphertextMessage);

impl SignalCiphertext {
    /// The framed bytes that go on the wire (`framing`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] for a message type a session never seals.
    pub(crate) fn frame(&self) -> Result<Vec<u8>, CryptoError> {
        framing::frame(&self.0)
    }

    /// The validated base key of a session-starting message; `None` for a
    /// ratchet message.
    pub(crate) fn session_starting_base_key(
        &self,
    ) -> Option<Result<CurvePublicKey, IdentityKeyError>> {
        match &self.0 {
            CiphertextMessage::PreKeySignalMessage(message) => Some(base_key(message)),
            _ => None,
        }
    }
}
