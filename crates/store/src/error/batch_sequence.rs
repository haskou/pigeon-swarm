// SPDX-License-Identifier: AGPL-3.0-only
//! The batch sequence sent to a node peer.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The batch sequence sent to a node peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BatchSequenceError {
    /// A node peer id of zero bytes or longer than the cap was offered for a
    /// batch sequence. The id is not in the error.
    #[error("the node peer id has an invalid length")]
    NodePeerIdInvalid,
    /// A stored batch sequence record is not exactly what the store writes
    /// (format byte, length). No read or raise rewrites it; only
    /// [`replace_malformed`](crate::batch_sequence::replace_malformed) does.
    #[error("the batch sequence record is malformed")]
    BatchSequenceMalformed,
    /// A batch sequence at or below the highest one already sent to the node
    /// was offered.
    #[error("the batch sequence is not above the highest sent")]
    BatchSequenceNotHigher,
    /// The stored batch sequence is no longer the one the caller read: another
    /// handle or process wrote it in between. Nothing was written; read it
    /// again and decide again.
    #[error("the stored batch sequence changed since it was read")]
    BatchSequenceChanged,
}
