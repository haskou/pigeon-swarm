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
mod tests {
    use pigeon_crypto::seed::Seed;

    use super::*;

    fn identity_key() -> IdentityPublicKey {
        Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
            .unwrap()
            .identity()
            .unwrap()
            .public_key()
            .unwrap()
    }

    fn envelope() -> Envelope {
        Envelope {
            sender_identity: identity_key(),
            sender_device: DeviceId::new(3).unwrap(),
            ciphertext: vec![9, 8, 7],
        }
    }

    #[test]
    fn the_identity_key_length_matches_the_crypto_crate() {
        assert_eq!(identity_key().serialize().len(), IDENTITY_KEY_BYTES);
    }

    #[test]
    fn an_envelope_survives_encoding() {
        let decoded = Envelope::decode(&envelope().encode()).unwrap();
        assert_eq!(decoded.sender_identity, identity_key());
        assert_eq!(decoded.sender_device.get(), 3);
        assert_eq!(decoded.ciphertext, [9, 8, 7]);
    }

    #[test]
    fn every_truncation_of_the_header_is_refused() {
        let bytes = envelope().encode();
        for length in 0..=ENVELOPE_HEADER_BYTES {
            assert_eq!(
                Envelope::decode(&bytes[..length]).err(),
                Some(EnvelopeError::Truncated),
                "length {length}"
            );
        }
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut bytes = envelope().encode();
        bytes[0] = 2;
        assert_eq!(
            Envelope::decode(&bytes).err(),
            Some(EnvelopeError::UnknownVersion)
        );
    }

    #[test]
    fn a_non_canonical_identity_key_is_refused() {
        let mut bytes = envelope().encode();
        bytes[1] = 0x06;
        assert_eq!(
            Envelope::decode(&bytes).err(),
            Some(EnvelopeError::InvalidIdentityKey)
        );
    }

    #[test]
    fn a_device_id_outside_the_range_is_refused() {
        let mut bytes = envelope().encode();
        bytes[ENVELOPE_HEADER_BYTES - 1] = 0;
        assert_eq!(
            Envelope::decode(&bytes).err(),
            Some(EnvelopeError::InvalidDeviceId)
        );
    }

    #[test]
    fn a_ciphertext_past_the_session_limit_is_refused() {
        let mut bytes = envelope().encode();
        bytes.resize(ENVELOPE_HEADER_BYTES + MAX_CIPHERTEXT_BYTES + 1, 0);
        assert_eq!(
            Envelope::decode(&bytes).err(),
            Some(EnvelopeError::CiphertextTooLarge)
        );
    }
}
