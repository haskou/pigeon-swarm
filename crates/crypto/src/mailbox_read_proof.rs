// SPDX-License-Identifier: AGPL-3.0-only
//! The read proof of a `Get` (ADR 0021 section 2.4).
//!
//! The reader asks the node for a challenge with the purpose "mailbox read" and
//! the mailbox id as subject, then the mailbox key `MK` signs, with `XEdDSA`:
//!
//! ```text
//! pigeon.mailbox-read.v1 || u8 len(node_peer_id) || node_peer_id || mailbox_id (32) || nonce (32)
//! ```
//!
//! The layout is the one of the retired `pigeon.mailbox-get.v1`: node-bound
//! (the proof is worthless at any other node), one-time nonce. Any node that
//! holds the registration verifies it with the `MK_public` the registration
//! carries. The purpose and the single use of the nonce, the expiry and the
//! redemption by the authenticated `PeerId` are the node's challenge store
//! (PS-496); this module is the signature.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::MAILBOX_READ_DOMAIN;

use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_proof::{MailboxProofError, node_bound_message};

const _: () = assert!(MAILBOX_READ_DOMAIN.len() == 22);

/// A read proof: the mailbox key's signature over a node-bound read challenge.
/// Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxReadProof(MailboxSignature);

impl MailboxReadProof {
    /// Signs the read of the mailbox of `mailbox_key` at the node that issued
    /// `nonce`.
    ///
    /// `node_peer_id` must be the peer id that the authenticated connection to
    /// the node proved, never a value taken from a message. The mailbox id is
    /// derived from the key itself, so a proof cannot name another mailbox.
    /// The signature is checked before the proof is returned.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails or the fresh signature
    /// does not verify.
    pub fn sign(
        mailbox_key: &MailboxKey,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let mailbox_public_key = mailbox_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = Self::signed_bytes(node_peer_id, &mailbox_public_key.mailbox_id(), nonce)?;
        let signature = mailbox_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        let proof = Self(signature);
        proof
            .verify(&mailbox_public_key, node_peer_id, nonce)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(proof)
    }

    /// Reads a proof received from outside.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] unless the input is exactly 64
    /// bytes. The signature itself is checked by [`Self::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        MailboxSignature::from_bytes(bytes)
            .map(Self)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The node's check, with the mailbox key of the stored registration, the
    /// node's own authenticated peer id and the nonce it issued for this
    /// connection. The mailbox id is derived from `mailbox_public_key`. A
    /// scalar `s >= L` is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, mailbox, node or nonce included.
    pub fn verify(
        &self,
        mailbox_public_key: &MailboxPublicKey,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(node_peer_id, &mailbox_public_key.mailbox_id(), nonce)?;
        mailbox_public_key
            .verify(&signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the mailbox key signs, rebuilt from the values the
    /// verifier holds.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_bytes(
        node_peer_id: &[u8],
        mailbox_id: &MailboxId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        node_bound_message(
            MAILBOX_READ_DOMAIN,
            node_peer_id,
            &[mailbox_id.as_bytes(), nonce.as_bytes()],
        )
    }

    /// The 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MAILBOX_SIGNATURE_LEN] {
        self.0.as_bytes()
    }
}

#[cfg(test)]
mod tests;
