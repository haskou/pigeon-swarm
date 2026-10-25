// SPDX-License-Identifier: AGPL-3.0-only
//! What travels inside a mailbox blob: who sent the ciphertext and the
//! ciphertext itself.
//!
//! The recipient needs the sender's identity key and device id before it can
//! build a session for a first message (`Session::accept`). Both are claims
//! until the ciphertext is decrypted: libsignal checks that the identity key
//! inside the first message hashes to the same account, so a forged header
//! fails to decrypt instead of impersonating anyone.
//!
//! Layout: version byte, 33-byte identity key, device id byte, ciphertext.
//!
//! The header is the same for both paths and stays version 1 (PS-482): a
//! device-bound session-starting message carries the sender's records and the
//! session binding inside its padded plaintext, never in this clear header
//! (`crate::frame`, ADR 0011 section 2.6), so nodes learn nothing new from it.

use pigeon_crypto::{device::DeviceId, identity::IdentityPublicKey, session::MAX_CIPHERTEXT_BYTES};

/// Version of the envelope layout; the first byte.
const ENVELOPE_VERSION: u8 = 1;

/// Length of a serialized identity public key (ADR 0001 section 2.9: one type
/// byte and 32 key bytes). A test below ties it to `pigeon-crypto`.
const IDENTITY_KEY_BYTES: usize = 33;

/// Bytes before the ciphertext: version, identity key, device id. This is all
/// a node can read of an envelope.
pub const ENVELOPE_HEADER_BYTES: usize = 1 + IDENTITY_KEY_BYTES + 1;

/// Why an envelope could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// Shorter than the header, or without any ciphertext.
    #[error("the envelope is truncated")]
    Truncated,
    /// The version byte is unknown.
    #[error("the envelope has an unknown version")]
    UnknownVersion,
    /// The sender identity key is not a canonical public key.
    #[error("the envelope sender identity key is invalid")]
    InvalidIdentityKey,
    /// The sender device id is outside `1..=127`.
    #[error("the envelope sender device id is invalid")]
    InvalidDeviceId,
    /// The ciphertext is larger than the session accepts.
    #[error("the envelope ciphertext is too large")]
    CiphertextTooLarge,
}

/// A ciphertext and the claimed identity of the device that sent it.
#[derive(Clone)]
pub struct Envelope {
    /// Identity key of the sending account (a claim until decryption succeeds).
    pub sender_identity: IdentityPublicKey,
    /// Sending device (a claim until decryption succeeds).
    pub sender_device: DeviceId,
    /// Session ciphertext, `1..=MAX_CIPHERTEXT_BYTES` bytes.
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// The bytes that go into the padded blob.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ENVELOPE_HEADER_BYTES + self.ciphertext.len());
        bytes.push(ENVELOPE_VERSION);
        bytes.extend_from_slice(&self.sender_identity.serialize());
        bytes.push(self.sender_device.get());
        bytes.extend_from_slice(&self.ciphertext);
        bytes
    }

    /// Reads an envelope received from outside, checking every field.
    ///
    /// # Errors
    /// An [`EnvelopeError`] naming the first field that is invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let (header, ciphertext) = bytes
            .split_at_checked(ENVELOPE_HEADER_BYTES)
            .ok_or(EnvelopeError::Truncated)?;
        if header[0] != ENVELOPE_VERSION {
            return Err(EnvelopeError::UnknownVersion);
        }
        if ciphertext.is_empty() {
            return Err(EnvelopeError::Truncated);
        }
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(EnvelopeError::CiphertextTooLarge);
        }
        let sender_identity = IdentityPublicKey::from_serialized(&header[1..=IDENTITY_KEY_BYTES])
            .map_err(|_| EnvelopeError::InvalidIdentityKey)?;
        let sender_device = DeviceId::new(header[ENVELOPE_HEADER_BYTES - 1])
            .map_err(|_| EnvelopeError::InvalidDeviceId)?;
        Ok(Self {
            sender_identity,
            sender_device,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
