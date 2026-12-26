// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes a key signs for a confirm, and that the node rebuilds to verify
//! it: the linking confirm (ADR 0025 section 2.8.3), the intro confirm (ADR
//! 0021 section 2.7) and the mailbox confirm (ADR 0021 sections 2.8, 2.11). The
//! bytes never travel and are never parsed.
//!
//! The linking and intro confirms are node-bound: the node peer id has a
//! one-byte length prefix, as in the other node-bound proofs, then the queue
//! key, the nonce, a count (1 to 64) and the 32-byte names. One builder gives the
//! fields of both ([`node_bound_confirm_fields`]), so the domain that the signer
//! puts in front is the only separator. The mailbox
//! confirm is self-certifying ([`mailbox_confirm_signed_fields`]): mailbox id, `u64`
//! confirm time, a count (1 to 64) and the digests. One confirm has one
//! encoding: fixed lengths, counts, and the strict order [`IntroBlobNames`] and
//! [`MailboxBlobDigests`] hold by type. No cryptography here (ADR 0004).
//! Offsets: ADR 0021 section 2.5.3, `mailbox_v1/confirm_statement.rs`.

use super::{
    IntroBlobNames, IntroQueueKey, MailboxBlobDigests,
    limits::{INTRO_BLOB_NAME_BYTES, MAILBOX_BLOB_DIGEST_BYTES},
};
use crate::{challenge::ChallengeNonce, limits::node_peer_id_length_prefix, mailbox_id::MailboxId};

/// Why the confirm bytes could not be built. Carries no byte of any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfirmStatementError {
    /// The node peer id is empty or longer than 255 bytes, so it has no
    /// one-byte length prefix.
    #[error("the node peer id must be 1 to 255 bytes")]
    NodePeerId,
}

/// The bytes a device key signs to confirm `names` of the intro queue `queue` at
/// the node `node_peer_id`, under the challenge `nonce`, after the domain of the
/// confirm: `INTRO_CONFIRM_DOMAIN` for the queue of a device (ADR 0021 §2.7) and
/// `LINKING_CONFIRM_DOMAIN` for a temporary queue (ADR 0025 §2.8.3).
///
/// `node_peer_id` must be the peer id the authenticated connection proved,
/// never a value from a message; the queue of a device is the key
/// `pigeon-crypto` derives from the account and device of the request.
///
/// # Errors
/// [`ConfirmStatementError::NodePeerId`] for an empty or over-long peer id.
pub fn node_bound_confirm_fields(
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    let peer_id_length =
        node_peer_id_length_prefix(node_peer_id).ok_or(ConfirmStatementError::NodePeerId)?;
    let mut fields = Vec::with_capacity(
        1 + node_peer_id.len()
            + queue.as_bytes().len()
            + nonce.as_bytes().len()
            + 1
            + names.len() * INTRO_BLOB_NAME_BYTES,
    );
    fields.push(peer_id_length);
    fields.extend_from_slice(node_peer_id);
    fields.extend_from_slice(queue.as_bytes());
    fields.extend_from_slice(nonce.as_bytes());
    fields.push(list_count(names.len()));
    for name in names.as_slice() {
        fields.extend_from_slice(name.as_bytes());
    }
    Ok(fields)
}

/// The bytes the mailbox key signs to confirm `digests` of the mailbox
/// `mailbox_id` at the time `confirm_ts_ms`, after `MAILBOX_CONFIRM_DOMAIN` (ADR
/// 0021 §2.8, §2.11; layout in the module documentation). Infallible: no field
/// has a free length.
#[must_use]
pub fn mailbox_confirm_signed_fields(
    mailbox_id: &MailboxId,
    confirm_ts_ms: u64,
    digests: &MailboxBlobDigests,
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(
        mailbox_id.as_bytes().len() + 8 + 1 + digests.len() * MAILBOX_BLOB_DIGEST_BYTES,
    );
    fields.extend_from_slice(mailbox_id.as_bytes());
    fields.extend_from_slice(&confirm_ts_ms.to_be_bytes());
    fields.push(list_count(digests.len()));
    for digest in digests.as_slice() {
        fields.extend_from_slice(digest.as_bytes());
    }
    fields
}

/// The one-byte count of a confirm list. The list types hold 1 to
/// `MAX_GET_BLOBS` (64) values, so the count always fits one byte; the
/// fallback is unreachable and would only produce bytes no key signed.
fn list_count(len: usize) -> u8 {
    u8::try_from(len).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests;
