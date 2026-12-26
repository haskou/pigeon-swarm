// SPDX-License-Identifier: AGPL-3.0-only
//! The subscribe of `/pigeon/mailbox-notify/1` (ADR 0036 rule 3): the mailbox
//! id and the mailbox key's `XEdDSA` signature (64) over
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
//! this module is the signature. The 96-byte layout has one home,
//! `pigeon_proto::mailbox_v1::notify`: this type takes and gives that layout
//! ([`MailboxNotifySubscribe::from_wire`], [`MailboxNotifySubscribe::to_wire`])
//! and reads only the signature out of it.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::MAILBOX_NOTIFY_DOMAIN;
use pigeon_proto::mailbox_v1::notify::MailboxNotifySubscribe as MailboxNotifyLayout;

use crate::mailbox_key::{MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_proof::{MailboxProofError, node_bound_fields};

const _: () = assert!(MAILBOX_NOTIFY_DOMAIN.as_bytes().len() == 24);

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
        let fields = Self::signed_fields(node_peer_id, &mailbox_id, nonce)?;
        let proof = mailbox_key
            .sign(MAILBOX_NOTIFY_DOMAIN, &fields)
            .map_err(|_| MailboxProofError::Internal)?;
        let subscribe = Self { mailbox_id, proof };
        subscribe
            .verify(&mailbox_public_key, node_peer_id, nonce)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(subscribe)
    }

    /// Takes the layout `pigeon-proto` read from a stream. Every layout has
    /// this form; the signature is checked by [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::SubscribeLayout`] if the proof is not a signature
    /// (it is 64 bytes by type, so this does not happen).
    pub fn from_wire(layout: &MailboxNotifyLayout) -> Result<Self, MailboxProofError> {
        Ok(Self {
            mailbox_id: layout.mailbox_id,
            proof: MailboxSignature::from_bytes(&layout.auth_proof)
                .map_err(|_| MailboxProofError::SubscribeLayout)?,
        })
    }

    /// The layout the client writes: the mailbox id, then the signature.
    #[must_use]
    pub fn to_wire(&self) -> MailboxNotifyLayout {
        MailboxNotifyLayout {
            mailbox_id: self.mailbox_id,
            auth_proof: *self.proof.as_bytes(),
        }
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
        let fields = Self::signed_fields(node_peer_id, &self.mailbox_id, nonce)?;
        let signature_holds = mailbox_public_key
            .verify(MAILBOX_NOTIFY_DOMAIN, &fields, &self.proof)
            .is_ok();
        let key_names_the_mailbox = mailbox_public_key.mailbox_id() == self.mailbox_id;
        if signature_holds && key_names_the_mailbox {
            Ok(())
        } else {
            Err(MailboxProofError::InvalidSignature)
        }
    }

    /// The bytes that the mailbox key signs after the domain, rebuilt from the
    /// values the verifier holds.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_fields(
        node_peer_id: &[u8],
        mailbox_id: &MailboxId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        node_bound_fields(node_peer_id, &[mailbox_id.as_bytes(), nonce.as_bytes()])
    }
}

#[cfg(test)]
mod tests;
