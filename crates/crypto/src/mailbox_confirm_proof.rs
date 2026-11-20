// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of a `ConfirmMailbox` (ADR 0021 sections 2.8 and 2.11): the
//! reader of a mailbox confirms blobs it has processed, so the nodes of the
//! mailbox swarm may delete them.
//!
//! The mailbox key `MK` signs, with `XEdDSA`, the bytes
//! `pigeon_proto::mailbox_v1::mailbox_confirm_signed_bytes` builds:
//!
//! ```text
//! pigeon.mailbox-confirm.v1 || mailbox_id (32) || u64 BE confirm_ts_ms || u8 n || n digests (32 each)
//! ```
//!
//! The confirm is self-certifying and not bound to a node (section 2.11): any
//! node that holds the registration verifies it with the `MK_public` the
//! registration carries, and the replicas apply the same confirm. It carries
//! no challenge nonce: a replay only repeats a confirm that was already
//! applied. The time window, the confirm floor and the deletion are the
//! node's (ADR 0021 section 2.11); this module is the signature. The mailbox
//! id is derived from the key on both sides, so a proof cannot name another
//! mailbox, and a digest is the `SHA-256` of the blob, the digest the write
//! proof of its `Put` signs ([`crate::mailbox_write_proof::BlobDigest`]), so
//! the confirmed set matches the stored one.
//!
//! The domain differs from `pigeon.mailbox-keys.v1` and
//! `pigeon.mailbox-read.v1` at byte 15 (from 0), so neither is a confirm.

use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{
    MAILBOX_CONFIRM_DOMAIN, MailboxBlobDigest, MailboxBlobDigests, mailbox_confirm_signed_bytes,
};

use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_proof::MailboxProofError;
use crate::mailbox_write_proof::BlobDigest;

const _: () = assert!(MAILBOX_CONFIRM_DOMAIN.len() == 25);

/// A mailbox confirm proof: the mailbox key's signature over the confirm of a
/// list of blob digests at one time. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxConfirmProof(MailboxSignature);

impl MailboxConfirmProof {
    /// Signs the confirm of `digests` of the mailbox of `mailbox_key` at
    /// `confirm_ts_ms` (milliseconds since the Unix epoch on the reader's
    /// clock).
    ///
    /// The mailbox id is derived from the key itself, so a proof cannot name
    /// another mailbox. The signature is checked before the proof is returned.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::Internal`] if signing fails or the fresh signature
    /// does not verify.
    pub fn sign(
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<Self, MailboxProofError> {
        let mailbox_public_key = mailbox_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = Self::signed_bytes(&mailbox_public_key.mailbox_id(), confirm_ts_ms, digests);
        let signature = mailbox_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        let proof = Self(signature);
        proof
            .verify(&mailbox_public_key, confirm_ts_ms, digests)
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

    /// The node's check, with the mailbox key of the stored registration and
    /// the time and digests of the request. The mailbox id is derived from
    /// `mailbox_public_key`. A scalar `s >= L` is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, mailbox, time or list of digests included.
    pub fn verify(
        &self,
        mailbox_public_key: &MailboxPublicKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(&mailbox_public_key.mailbox_id(), confirm_ts_ms, digests);
        mailbox_public_key
            .verify(&signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the mailbox key signs, rebuilt from the values the
    /// verifier holds (layout in `pigeon-proto`).
    #[must_use]
    pub fn signed_bytes(
        mailbox_id: &MailboxId,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Vec<u8> {
        mailbox_confirm_signed_bytes(mailbox_id, confirm_ts_ms, digests)
    }

    /// The 64 signature bytes, the `signature` field of the request.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MAILBOX_SIGNATURE_LEN] {
        self.0.as_bytes()
    }
}

/// The digest a confirm names for a blob whose write proof signed `digest`:
/// the same 32 bytes, as the wire type of a confirm list.
#[must_use]
pub fn confirm_digest(digest: &BlobDigest) -> MailboxBlobDigest {
    MailboxBlobDigest::new(*digest.as_bytes())
}

#[cfg(test)]
mod tests;
