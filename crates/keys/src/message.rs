// SPDX-License-Identifier: AGPL-3.0-only
//! libsignal's session messages behind fields private to the key adapter: the
//! ciphertext a session sealed or the framing read, and the session-starting
//! message in it. Every key inside them is read through the canonical parser.
//! The wire tags are the framing's (`pigeon-crypto`); this file only parses
//! and serializes the libsignal body.

use libsignal_protocol::{CiphertextMessage, PreKeySignalMessage, SignalMessage};

use crate::curve::CurvePublicKey;
use crate::error::{KeysError, PublicKeyError};

/// The base key of `message`, validated (ADR 0001 section 2.9 \[A2\]).
fn base_key(message: &PreKeySignalMessage) -> Result<CurvePublicKey, PublicKeyError> {
    CurvePublicKey::from_libsignal_key(message.base_key())
}

/// The two kinds of message a session seals and reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiphertextKind {
    /// A ratchet message (libsignal's `SignalMessage`).
    Ratchet,
    /// The first message of a session (libsignal's `PreKeySignalMessage`).
    SessionStart,
}

/// A session ciphertext: sealed by the encrypt wrapper of the adapter, or
/// parsed from the body the framing read. No method returns a libsignal key
/// value.
pub struct SignalCiphertext(pub(crate) CiphertextMessage);

impl SignalCiphertext {
    /// Parses `body` as a message of `kind`.
    ///
    /// # Errors
    ///
    /// [`KeysError::MalformedMessage`] if libsignal cannot parse it.
    pub fn parse(kind: CiphertextKind, body: &[u8]) -> Result<Self, KeysError> {
        let message = match kind {
            CiphertextKind::Ratchet => {
                SignalMessage::try_from(body).map(CiphertextMessage::SignalMessage)
            }
            CiphertextKind::SessionStart => {
                PreKeySignalMessage::try_from(body).map(CiphertextMessage::PreKeySignalMessage)
            }
        };
        message.map(Self).map_err(|_| KeysError::MalformedMessage)
    }

    /// The kind of the message; `None` for a type a session never seals or
    /// reads (sender key or plaintext content).
    #[must_use]
    pub const fn kind(&self) -> Option<CiphertextKind> {
        match &self.0 {
            CiphertextMessage::SignalMessage(_) => Some(CiphertextKind::Ratchet),
            CiphertextMessage::PreKeySignalMessage(_) => Some(CiphertextKind::SessionStart),
            _ => None,
        }
    }

    /// libsignal's serialization of the message, without a tag.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.0.serialize()
    }

    /// Whether this is a session-starting message.
    #[must_use]
    pub const fn starts_session(&self) -> bool {
        matches!(self.kind(), Some(CiphertextKind::SessionStart))
    }

    /// The validated base key of a session-starting message; `None` for a
    /// ratchet message.
    #[must_use]
    pub fn session_starting_base_key(&self) -> Option<Result<CurvePublicKey, PublicKeyError>> {
        match &self.0 {
            CiphertextMessage::PreKeySignalMessage(message) => Some(base_key(message)),
            _ => None,
        }
    }
}

/// A session-starting message (libsignal's `PreKeySignalMessage`). No method
/// returns a libsignal value.
pub struct SignalPreKeyMessage(PreKeySignalMessage);

impl SignalPreKeyMessage {
    /// The session-starting message `message` is; `None` for a ratchet
    /// message.
    #[must_use]
    pub fn of(message: SignalCiphertext) -> Option<Self> {
        match message.0 {
            CiphertextMessage::PreKeySignalMessage(message) => Some(Self(message)),
            _ => None,
        }
    }

    /// The one-time prekey id the sender wrote, not authenticated; `None` when
    /// the sender used none.
    #[must_use]
    pub fn pre_key_id(&self) -> Option<u32> {
        self.0.pre_key_id().map(u32::from)
    }

    /// The sender's identity key, validated, as its curve key.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError`] if the key is not canonical.
    pub fn identity_key(&self) -> Result<CurvePublicKey, PublicKeyError> {
        CurvePublicKey::from_libsignal_key(self.0.identity_key().public_key())
    }

    /// The base key, validated.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError`] if the key is not canonical.
    pub fn base_key(&self) -> Result<CurvePublicKey, PublicKeyError> {
        base_key(&self.0)
    }

    /// The registration id the sender announced, for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn registration_id(&self) -> u32 {
        self.0.registration_id()
    }

    /// The base key exactly as the message carries it, for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn wire_base_key(&self) -> Vec<u8> {
        self.0.base_key().serialize().to_vec()
    }
}
