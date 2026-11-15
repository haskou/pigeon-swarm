// SPDX-License-Identifier: AGPL-3.0-only
//! What travels inside a mailbox blob: who sent the ciphertext and the
//! ciphertext itself.
//!
//! The recipient needs the sender's identity key, the `pq_key_hash` the sender
//! claims for its account and the device id before it can build a session for
//! a first message. All three are claims until the ciphertext is decrypted and
//! bound: the identity key and the claim name an account together
//! (`ClaimedPqKeyHash::claimed_account`, spec section 3.13.7), and that account
//! must be the account of a verified device before anything is trusted
//! (`UnboundFirstMessage::bind`, [`crate::inbox::Inbox::open_established`]), so
//! a forged header fails instead of impersonating anyone.
//!
//! Layout (version 2): version byte, 33-byte identity key, 32-byte claim,
//! device id byte, ciphertext. Fixed offsets, one encoding. A version 1
//! envelope (35-byte header, no claim) is refused by its version byte and never
//! read under this layout, where its ciphertext would be taken for a claim.
//!
//! The header is the same for both paths (ADR 0011 section 2.6): a
//! device-bound session-starting message carries the sender's records and the
//! session binding inside its padded plaintext, never in this clear header
//! (`crate::frame`), so nodes learn nothing new from it.

use pigeon_crypto::{
    account::{PQ_KEY_HASH_LEN, claim::ClaimedPqKeyHash},
    device::DeviceId,
    identity::IdentityPublicKey,
    session::MAX_CIPHERTEXT_BYTES,
};

/// Version of the envelope layout; the first byte. There is no reader of any
/// other version.
const ENVELOPE_VERSION: u8 = 2;

/// Length of a serialized identity public key (ADR 0001 section 2.9: one type
/// byte and 32 key bytes). A test below ties it to `pigeon-crypto`.
const IDENTITY_KEY_BYTES: usize = 33;

/// Offset of the sender's `pq_key_hash` claim: after the version byte and the
/// identity key.
const CLAIM_OFFSET: usize = 1 + IDENTITY_KEY_BYTES;

/// Offset of the sender device id: after the claim.
const DEVICE_OFFSET: usize = CLAIM_OFFSET + PQ_KEY_HASH_LEN;

/// Bytes before the ciphertext: version 1, identity key 33, claim 32, device
/// id 1, so 67. This is all a node can read of an envelope.
pub const ENVELOPE_HEADER_BYTES: usize = DEVICE_OFFSET + 1;

/// The claim a temporary linking identity writes (ADR 0025 section 2.8.4): it
/// has no post-quantum key, so its reply envelope carries this fixed all-zero
/// marker, one value, never an ignored field, so one reply has one header. No
/// account claims it: a PQ key whose `pq_key_hash` is all zero would be a
/// SHA-256 preimage, so the account it names with any identity key is the
/// account of no verified device, and a normal inbox, which never treats it
/// apart, refuses it at the account compare or the bind.
pub const TEMPORARY_SENDER_CLAIM: ClaimedPqKeyHash =
    ClaimedPqKeyHash::from_bytes([0; PQ_KEY_HASH_LEN]);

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
    /// The `pq_key_hash` the sender claims for its account: with
    /// `sender_identity` it names the sending account, a claim until that
    /// account is matched with verified state.
    pub sender_claim: ClaimedPqKeyHash,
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
        bytes.extend_from_slice(self.sender_claim.as_bytes());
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
        let sender_identity = IdentityPublicKey::from_serialized(&header[1..CLAIM_OFFSET])
            .map_err(|_| EnvelopeError::InvalidIdentityKey)?;
        let mut claim = [0; PQ_KEY_HASH_LEN];
        claim.copy_from_slice(&header[CLAIM_OFFSET..DEVICE_OFFSET]);
        let sender_device =
            DeviceId::new(header[DEVICE_OFFSET]).map_err(|_| EnvelopeError::InvalidDeviceId)?;
        Ok(Self {
            sender_identity,
            sender_claim: ClaimedPqKeyHash::from_bytes(claim),
            sender_device,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
