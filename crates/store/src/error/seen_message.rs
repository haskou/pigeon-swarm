// SPDX-License-Identifier: AGPL-3.0-only
//! The set of seen message ids: its records.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no account, message id, device key hash or record name.

use thiserror::Error;

/// The set of seen message ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeenMessageError {
    /// A stored record of the set is not the one this store writes, or one message is stored in
    /// both of its forms. It is never read as "not seen": the blob that asked stays retryable.
    #[error("a seen message record is malformed")]
    SeenMessageMalformed,
    /// The owed entry that was to be settled is not owed any more: another settle got there first,
    /// so no second acknowledgement is queued for it.
    #[error("the seen message is not owed an acknowledgement")]
    SeenMessageNotOwed,
}
