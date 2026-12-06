// SPDX-License-Identifier: AGPL-3.0-only
//! Why a custody ledger is refused: a record the writer would not produce, or a
//! change that breaks a rule of the ledger. No variant carries an id, a peer id
//! or a record byte.

use crate::record::LayoutError;

/// The reason a ledger or a record of one breaks its rules (module `custody`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// The record breaks the fixed layout (format byte, a length, a prefix, the
    /// canonical form).
    #[error("the ledger record breaks its layout")]
    Layout(#[from] LayoutError),
    /// The ledger holds no node: an empty ledger is no record.
    #[error("the ledger holds no node")]
    NoNodes,
    /// A peer id has no bytes or more than the cap of a peer id.
    #[error("a node peer id has an invalid length")]
    PeerIdLength,
    /// The nodes are not in strictly increasing peer id order.
    #[error("the ledger nodes are not in strictly increasing order")]
    NodesNotIncreasing,
    /// A node holds no batch and no list.
    #[error("a node holds no batch and no list")]
    EmptyNode,
    /// A list has no id, or a sequence of 0 or of the largest number.
    #[error("a listed set of keys is empty or has an unusable sequence")]
    ListInvalid,
    /// An id is 0 or above the largest prekey id.
    #[error("a ledger id is outside its range")]
    IdOutOfRange,
    /// An id appears twice in the ledger (lists and batches of every node).
    #[error("a ledger id appears twice")]
    IdRepeated,
    /// The batches of a node are not in strictly increasing sequence order.
    #[error("the batches of a node are not in strictly increasing order")]
    BatchNotLater,
    /// A batch holds no id.
    #[error("a batch holds no id")]
    EmptyBatch,
    /// The kept signed bytes of a batch are of another sequence, or name ids
    /// that the batch does not hold, in another order.
    #[error("the signed bytes of a batch do not match the batch")]
    SignedBatchMismatch,
    /// The flags of a batch (confirmed, signed bytes kept, sent again) are not
    /// one of the four states.
    #[error("a batch is in no state")]
    NoState,
    /// A node keeps two batches with signed bytes.
    #[error("a node keeps two signed batches")]
    SecondUnsentBatch,
    /// The signed bytes of a batch do not encode or decode as a prekey batch.
    #[error("the signed bytes of a batch are not a canonical prekey batch")]
    SignedBatchEncoding,
    /// The ledger holds more ids than the cap of held one-time prekeys.
    #[error("the ledger holds more ids than the held cap")]
    TooManyIds,
}
