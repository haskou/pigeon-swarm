// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes the temporary device key signs for a `ConfirmLinkingIntro` (ADR
//! 0025 §2.8.3, "The confirm"), and that the node rebuilds to verify it.
//!
//! The bytes never travel and are never parsed: the device builds them from
//! the values it sends, the node from the values it holds (its own peer id,
//! the queue key it derives, the nonce it issued) and the names of the
//! request. The node peer id is the only field of a free length, so it has a
//! one-byte length prefix, the layout of the other node-bound proofs
//! (`pigeon.intro-read.v1`, `pigeon.linking-close.v1`). The names come last,
//! after a one-byte count, each exactly 32 bytes:
//!
//! | Offset | Field | Bytes |
//! |---|---|---|
//! | 0 | domain [`LINKING_CONFIRM_DOMAIN`] | 25 |
//! | 25 | `p`, the length of the node peer id (1 to 255) | 1 |
//! | 26 | node peer id | `p` |
//! | 26 + `p` | intro queue key of (temporary account, device 1) | 32 |
//! | 58 + `p` | nonce of the `INTRO_READ` challenge | 32 |
//! | 90 + `p` | `n`, the number of names (1 to 64) | 1 |
//! | 91 + `p` | the names, strictly ascending | 32 x `n` |
//!
//! One confirm has one encoding: every field but the peer id has a fixed
//! length, the peer id and the names carry their counts, and the names are in
//! the strict order [`IntroBlobNames`] holds by type. No cryptography here
//! (ADR 0004): the signature is `pigeon-crypto`'s.

use super::{IntroBlobNames, IntroQueueKey, LINKING_CONFIRM_DOMAIN, limits::INTRO_BLOB_NAME_BYTES};
use crate::{challenge::ChallengeNonce, limits::MAX_NODE_PEER_ID_BYTES};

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
    let peer_id_length = u8::try_from(node_peer_id.len())
        .ok()
        .filter(|length| *length > 0 && usize::from(*length) <= MAX_NODE_PEER_ID_BYTES)
        .ok_or(ConfirmStatementError::NodePeerId)?;
    // `IntroBlobNames` holds 1 to `MAX_GET_BLOBS` (64) names, so the count
    // always fits one byte; the fallback is unreachable and would only
    // produce bytes no device signed.
    let name_count = u8::try_from(names.len()).unwrap_or(u8::MAX);
    let mut message = Vec::with_capacity(
        LINKING_CONFIRM_DOMAIN.len()
            + 1
            + node_peer_id.len()
            + queue.as_bytes().len()
            + nonce.as_bytes().len()
            + 1
            + names.len() * INTRO_BLOB_NAME_BYTES,
    );
    message.extend_from_slice(LINKING_CONFIRM_DOMAIN);
    message.push(peer_id_length);
    message.extend_from_slice(node_peer_id);
    message.extend_from_slice(queue.as_bytes());
    message.extend_from_slice(nonce.as_bytes());
    message.push(name_count);
    for name in names.as_slice() {
        message.extend_from_slice(name.as_bytes());
    }
    Ok(message)
}

#[cfg(test)]
mod tests;
