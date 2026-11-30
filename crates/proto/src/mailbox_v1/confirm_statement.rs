// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes a key signs for a confirm, and that the node rebuilds to verify
//! it: the linking confirm (ADR 0025 section 2.8.3), the intro confirm (ADR
//! 0021 section 2.7) and the mailbox confirm (ADR 0021 sections 2.8, 2.11). The
//! bytes never travel and are never parsed.
//!
//! The linking and intro confirms are node-bound: the node peer id has a
//! one-byte length prefix, as in the other node-bound proofs, then the queue
//! key, the nonce, a count (1 to 64) and the 32-byte names; the layouts are
//! equal after the domain ([`LINKING_CONFIRM_DOMAIN`],
//! [`INTRO_CONFIRM_DOMAIN`]), so the domain is the only separator. The mailbox
//! confirm is self-certifying ([`MAILBOX_CONFIRM_DOMAIN`]): mailbox id, `u64`
//! confirm time, a count (1 to 64) and the digests. One confirm has one
//! encoding: fixed lengths, counts, and the strict order [`IntroBlobNames`] and
//! [`MailboxBlobDigests`] hold by type. No cryptography here (ADR 0004).
//! Offsets: ADR 0011 section 2.6.8, `mailbox_v1/confirm_statement.rs`.

use super::{
    INTRO_CONFIRM_DOMAIN, IntroBlobNames, IntroQueueKey, LINKING_CONFIRM_DOMAIN,
    MAILBOX_CONFIRM_DOMAIN, MailboxBlobDigests,
    limits::{INTRO_BLOB_NAME_BYTES, MAILBOX_BLOB_DIGEST_BYTES},
};
use crate::{challenge::ChallengeNonce, limits::MAX_NODE_PEER_ID_BYTES, mailbox_id::MailboxId};

/// Why the confirm bytes could not be built. Carries no byte of any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfirmStatementError {
    /// The node peer id is empty or longer than 255 bytes, so it has no
    /// one-byte length prefix.
    #[error("the node peer id must be 1 to 255 bytes")]
    NodePeerId,
}

/// The bytes the temporary device key signs to confirm `names` of `queue` at
/// the node `node_peer_id`, under the challenge `nonce` (layout in the module
/// documentation).
///
/// `node_peer_id` must be the peer id the authenticated connection proved,
/// never a value from a message.
///
/// # Errors
/// [`ConfirmStatementError::NodePeerId`] for an empty or over-long peer id.
pub fn linking_confirm_signed_bytes(
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    node_bound_confirm(LINKING_CONFIRM_DOMAIN, node_peer_id, queue, nonce, names)
}

/// The bytes the device authentication key signs to confirm `names` of its
/// intro queue `queue` at the node `node_peer_id`, under the `INTRO_READ`
/// challenge `nonce` (ADR 0021 §2.7; layout in the module documentation).
///
/// `node_peer_id` must be the peer id the authenticated connection proved,
/// never a value from a message, and `queue` the key `pigeon-crypto` derives
/// from the account and device of the request.
///
/// # Errors
/// [`ConfirmStatementError::NodePeerId`] for an empty or over-long peer id.
pub fn intro_confirm_signed_bytes(
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    node_bound_confirm(INTRO_CONFIRM_DOMAIN, node_peer_id, queue, nonce, names)
}

/// The bytes the mailbox key signs to confirm `digests` of the mailbox
/// `mailbox_id` at the time `confirm_ts_ms` (ADR 0021 §2.8, §2.11; layout in
/// the module documentation). Infallible: no field has a free length.
#[must_use]
pub fn mailbox_confirm_signed_bytes(
    mailbox_id: &MailboxId,
    confirm_ts_ms: u64,
    digests: &MailboxBlobDigests,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        MAILBOX_CONFIRM_DOMAIN.len()
            + mailbox_id.as_bytes().len()
            + 8
            + 1
            + digests.len() * MAILBOX_BLOB_DIGEST_BYTES,
    );
    message.extend_from_slice(MAILBOX_CONFIRM_DOMAIN);
    message.extend_from_slice(mailbox_id.as_bytes());
    message.extend_from_slice(&confirm_ts_ms.to_be_bytes());
    message.push(list_count(digests.len()));
    for digest in digests.as_slice() {
        message.extend_from_slice(digest.as_bytes());
    }
    message
}

/// The node-bound layout the linking confirm and the intro confirm share,
/// under `domain`.
fn node_bound_confirm(
    domain: &[u8],
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    let peer_id_length = u8::try_from(node_peer_id.len())
        .ok()
        .filter(|length| *length > 0 && usize::from(*length) <= MAX_NODE_PEER_ID_BYTES)
        .ok_or(ConfirmStatementError::NodePeerId)?;
    let mut message = Vec::with_capacity(
        domain.len()
            + 1
            + node_peer_id.len()
            + queue.as_bytes().len()
            + nonce.as_bytes().len()
            + 1
            + names.len() * INTRO_BLOB_NAME_BYTES,
    );
    message.extend_from_slice(domain);
    message.push(peer_id_length);
    message.extend_from_slice(node_peer_id);
    message.extend_from_slice(queue.as_bytes());
    message.extend_from_slice(nonce.as_bytes());
    message.push(list_count(names.len()));
    for name in names.as_slice() {
        message.extend_from_slice(name.as_bytes());
    }
    Ok(message)
}

/// The one-byte count of a confirm list. The list types hold 1 to
/// `MAX_GET_BLOBS` (64) values, so the count always fits one byte; the
/// fallback is unreachable and would only produce bytes no key signed.
fn list_count(len: usize) -> u8 {
    u8::try_from(len).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests;
