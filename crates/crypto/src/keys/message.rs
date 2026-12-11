// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's session messages behind fields private to the key adapter: the
//! ciphertext a session sealed or the framing read, and the session-starting
//! message in it. Every key inside them is read through the canonical parser.
//! The wire tags are the framing's (`crate::framing`); this file only parses
//! and serializes the libsignal body.

use std::ops::Deref;

use libsignal_protocol::{CiphertextMessage, PreKeySignalMessage, SignalMessage};

use super::CurvePublicKey;
use crate::error::{CryptoError, IdentityKeyError};
use crate::identity::IdentityPublicKey;

/// The base key of `message`, validated (ADR 0001 section 2.9 \[A2\]).
fn base_key(message: &PreKeySignalMessage) -> Result<CurvePublicKey, IdentityKeyError> {
    CurvePublicKey::from_libsignal_key(message.base_key())
}

/// The two kinds of message a session seals and reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CiphertextKind {
    /// A ratchet message (libsignal's `SignalMessage`).
    Ratchet,
    /// The first message of a session (libsignal's `PreKeySignalMessage`).
    SessionStart,
}

/// A session ciphertext: sealed by the encrypt wrapper of the adapter, or
/// parsed from the body the framing read. No method returns a libsignal key
/// value.
pub(crate) struct SignalCiphertext(pub(super) CiphertextMessage);

impl SignalCiphertext {
    /// Parses `body` as a message of `kind`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MalformedMessage`] if libsignal cannot parse it.
    pub(crate) fn parse(kind: CiphertextKind, body: &[u8]) -> Result<Self, CryptoError> {
        let message = match kind {
            CiphertextKind::Ratchet => {
                SignalMessage::try_from(body).map(CiphertextMessage::SignalMessage)
            }
            CiphertextKind::SessionStart => {
                PreKeySignalMessage::try_from(body).map(CiphertextMessage::PreKeySignalMessage)
            }
        };
        message.map(Self).map_err(|_| CryptoError::MalformedMessage)
    }

    /// The kind of the message; `None` for a type a session never seals or
    /// reads (sender key or plaintext content).
    pub(crate) const fn kind(&self) -> Option<CiphertextKind> {
        match &self.0 {
            CiphertextMessage::SignalMessage(_) => Some(CiphertextKind::Ratchet),
            CiphertextMessage::PreKeySignalMessage(_) => Some(CiphertextKind::SessionStart),
            _ => None,
        }
    }

    /// libsignal's serialization of the message, without a tag.
    pub(crate) fn body(&self) -> &[u8] {
        self.0.serialize()
    }

    /// Whether this is a session-starting message.
    pub(crate) const fn starts_session(&self) -> bool {
        matches!(self.kind(), Some(CiphertextKind::SessionStart))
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

/// libsignal's message, for the decrypt call of the session module
/// (`session/decrypt.rs`), which names libsignal itself. A message reaches a
/// key only through libsignal's own getters, which only the adapter calls.
impl Deref for SignalCiphertext {
    type Target = CiphertextMessage;

    fn deref(&self) -> &CiphertextMessage {
        &self.0
    }
}

/// A session-starting message (libsignal's `PreKeySignalMessage`). No method
/// returns a libsignal value.
pub(crate) struct SignalPreKeyMessage(PreKeySignalMessage);

impl SignalPreKeyMessage {
    /// The session-starting message `message` is; `None` for a ratchet
    /// message.
    pub(crate) fn of(message: SignalCiphertext) -> Option<Self> {
        match message.0 {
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
