// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of a `ConfirmMailbox` (ADR 0021 sections 2.8 and 2.11): the reader
//! confirms blobs it has processed, so the nodes of the swarm may delete them.
//! `MK` signs with `XEdDSA`, under the domain `pigeon.mailbox-confirm.v1`, the
//! fields of `pigeon_proto::mailbox_v1::mailbox_confirm_signed_fields`.
//!
//! The confirm is self-certifying and bound to no node: any node holding the
//! registration verifies it, and carries no challenge nonce, since a replay
//! only repeats an applied confirm. Window, floor and deletion are the node's;
//! this module is the signature. The mailbox id is derived from the key on both
//! sides, and each digest is the blob's `SHA-256`, the one its write proof
//! signs ([`crate::mailbox_write_proof::BlobDigest`]). The domain differs from
//! `pigeon.mailbox-keys.v1` and `pigeon.mailbox-read.v1` at byte 15. Notes: ADR
//! 0021 section 2.5.3, `mailbox_confirm_proof.rs`.

use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{
    MAILBOX_CONFIRM_DOMAIN, MailboxBlobDigest, MailboxBlobDigests, mailbox_confirm_signed_fields,
};

use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature};
use crate::mailbox_proof::MailboxProofError;
use crate::mailbox_write_proof::BlobDigest;

const _: () = assert!(MAILBOX_CONFIRM_DOMAIN.as_bytes().len() == 25);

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
        let fields = Self::signed_fields(&mailbox_public_key.mailbox_id(), confirm_ts_ms, digests);
        let signature = mailbox_key
            .sign(MAILBOX_CONFIRM_DOMAIN, &fields)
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
        let fields = Self::signed_fields(&mailbox_public_key.mailbox_id(), confirm_ts_ms, digests);
        mailbox_public_key
            .verify(MAILBOX_CONFIRM_DOMAIN, &fields, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the mailbox key signs after the domain, rebuilt from the
    /// values the verifier holds (layout in `pigeon-proto`).
    #[must_use]
    pub fn signed_fields(
        mailbox_id: &MailboxId,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Vec<u8> {
        mailbox_confirm_signed_fields(mailbox_id, confirm_ts_ms, digests)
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
