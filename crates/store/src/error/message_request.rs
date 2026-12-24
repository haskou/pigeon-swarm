// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: their records, their eviction and the setting that refuses strangers.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and carry no
//! account, record name or time.

use thiserror::Error;

/// The records of a message request, the compare-and-swap of its eviction and the refusals of the
/// delete the user asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MessageRequestError {
    /// The head of a request, or one of its texts, is not exactly what this store writes. It is
    /// never read as "no request" or "no text" and never rewritten.
    #[error("a message request record is malformed")]
    RequestMalformed,
    /// The head of the request to evict no longer holds the bytes the decision was made from, or
    /// the profile no longer holds the count of requests it was decided at. Nothing was removed.
    #[error("the message request changed since its eviction was decided")]
    RequestChanged,
    /// The account to evict has a correspondent record: an accepted account is never evicted.
    /// Nothing was removed.
    #[error("the account of the message request is an accepted correspondent")]
    RequestAccepted,
    /// A record that the removal of the request reads (its contact or its history counter, and at
    /// an eviction its head or its list) does not read back. Nothing was removed, so the caller
    /// may take another victim.
    #[error("the message request to evict does not read back")]
    RequestUnreadable,
    /// The account named by a delete has no request head: it is no message request (it was never
    /// one, it was accepted, or it was removed already). Nothing was removed.
    #[error("the account has no message request")]
    NotARequest,
    /// The account cannot become an accepted correspondent while a text of its message request is
    /// left: the acceptance moves the texts into the chat history first, in the same transaction.
    /// Nothing was written.
    #[error("a text of the message request is not in the chat history yet")]
    RequestTextsLeft,
    /// The setting that refuses strangers holds a value this store does not write. A receive reads
    /// it as on; the next write replaces it.
    #[error("the setting that refuses strangers is malformed")]
    StrangerSettingMalformed,
    /// A page of the list of requests was asked with a size of 0 or above the most requests a page
    /// holds. Nothing was read.
    #[error("the page size of the message requests is out of range")]
    PageSizeOutOfRange,
}
