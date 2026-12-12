// SPDX-License-Identifier: AGPL-3.0-only
//! The subscribe of `/pigeon/mailbox-notify/1` (ADR 0036 rule 3): exactly 96
//! bytes, `mailbox_id` (32) then the mailbox key's `XEdDSA` signature (64) over
//!
//! ```text
//! pigeon.mailbox-notify.v1 || u8 len(node_peer_id) || node_peer_id || mailbox_id (32) || nonce (32)
//! ```
//!
//! The layout of the read proof under its own domain: node-bound, with the
//! nonce the node drew for this one stream. The node verifies with the
//! `MK_public` of the registration the subscribe names, or with the stand-in
//! key for an unknown id, so both paths do the same work (ADR 0036 rule 3
//! item 3). The nonce, the order of the checks and the caps are the node's;
//! this module is the layout and the signature.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::{MAILBOX_ID_BYTES, MailboxId};
use pigeon_proto::mailbox_v1::MAILBOX_NOTIFY_DOMAIN;

use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_proof::{MailboxProofError, node_bound_message};

/// The fixed length of a mailbox subscribe: the mailbox id and the signature
/// (ADR 0036 rule 3). The protocol id fixes it, so the node reads exactly this
/// many bytes.
pub const MAILBOX_NOTIFY_SUBSCRIBE_LEN: usize = MAILBOX_ID_BYTES + MAILBOX_SIGNATURE_LEN;

const _: () = assert!(MAILBOX_NOTIFY_SUBSCRIBE_LEN == 96);
const _: () = assert!(MAILBOX_NOTIFY_DOMAIN.len() == 24);

/// A mailbox subscribe: the mailbox it names and the mailbox key's signature
/// over a node-bound notify nonce. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxNotifySubscribe {
    mailbox_id: MailboxId,
    proof: MailboxSignature,
}

impl MailboxNotifySubscribe {
    /// Signs the subscribe to the mailbox of `mailbox_key` at the node that
    /// drew `nonce` for this stream.
    ///
    /// `node_peer_id` must be the peer id that the authenticated connection to
    /// the node proved. The mailbox id is derived from the key, and the
    /// subscribe is verified before it is returned.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails or the fresh subscribe
    /// does not verify.
    pub fn sign(
        mailbox_key: &MailboxKey,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let mailbox_public_key = mailbox_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let mailbox_id = mailbox_public_key.mailbox_id();
        let signed = Self::signed_bytes(node_peer_id, &mailbox_id, nonce)?;
        let proof = mailbox_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        let subscribe = Self { mailbox_id, proof };
        subscribe
            .verify(&mailbox_public_key, node_peer_id, nonce)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(subscribe)
    }

    /// Reads a subscribe received from a stream. Every 96-byte string has this
    /// layout; the signature is checked by [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::SubscribeLayout`] unless `bytes` is exactly
    /// [`MAILBOX_NOTIFY_SUBSCRIBE_LEN`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        let bytes: &[u8; MAILBOX_NOTIFY_SUBSCRIBE_LEN] = bytes
            .try_into()
            .map_err(|_| MailboxProofError::SubscribeLayout)?;
        let (mailbox_id, proof) = bytes
            .split_first_chunk::<MAILBOX_ID_BYTES>()
            .ok_or(MailboxProofError::SubscribeLayout)?;
        Ok(Self {
            mailbox_id: MailboxId::new(*mailbox_id),
            proof: MailboxSignature::from_bytes(proof)
                .map_err(|_| MailboxProofError::SubscribeLayout)?,
        })
    }

    /// The 96 bytes the client writes: the mailbox id, then the signature.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; MAILBOX_NOTIFY_SUBSCRIBE_LEN] {
        let mut bytes = [0; MAILBOX_NOTIFY_SUBSCRIBE_LEN];
        let (mailbox_id, proof) = bytes.split_at_mut(MAILBOX_ID_BYTES);
        mailbox_id.copy_from_slice(self.mailbox_id.as_bytes());
        proof.copy_from_slice(self.proof.as_bytes());
        bytes
    }

    /// The mailbox the subscribe names, which the node looks up.
    #[must_use]
    pub const fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The node's check, with the mailbox key of the registration that
    /// [`Self::mailbox_id`] names (or the stand-in key), the node's own
    /// authenticated peer id and the nonce it drew for this stream. The
    /// signature is checked whether or not the key names this mailbox, so a
    /// stand-in key costs the same work. A scalar `s >= L` is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::InvalidSignature`] when the signature does not
    /// verify or the key is not the key of the named mailbox.
    pub fn verify(
        &self,
        mailbox_public_key: &MailboxPublicKey,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(node_peer_id, &self.mailbox_id, nonce)?;
        let signature_holds = mailbox_public_key.verify(&signed, &self.proof).is_ok();
        let key_names_the_mailbox = mailbox_public_key.mailbox_id() == self.mailbox_id;
        if signature_holds && key_names_the_mailbox {
            Ok(())
        } else {
            Err(MailboxProofError::InvalidSignature)
        }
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
            MAILBOX_NOTIFY_DOMAIN,
            node_peer_id,
            &[mailbox_id.as_bytes(), nonce.as_bytes()],
        )
    }
}

#[cfg(test)]
mod tests;
