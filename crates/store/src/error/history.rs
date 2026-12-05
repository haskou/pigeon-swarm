// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history: its rows, its counter and its page reads.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no message text, account, record name or index.

use thiserror::Error;

/// The local chat history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HistoryError {
    /// The rows of a conversation are not the ones its counter says: a row is
    /// missing or a row is already where the next one goes. Nothing was
    /// written. Deleting the conversation clears it.
    #[error("the chat history of the conversation is damaged")]
    HistoryDamaged,
    /// A stored history row or counter is not exactly what the store writes,
    /// or a text the store would not write was offered. Nothing was written.
    #[error("a chat history record is malformed")]
    HistoryMalformed,
    /// The cursor of a page read lies above the end of the conversation.
    #[error("the history cursor is above the end of the conversation")]
    CursorOutOfRange,
    /// The conversation holds as many messages as a counter can count.
    #[error("the chat history counter cannot be advanced")]
    HistoryCounterOverflow,
    /// A generic writer was given a name in the namespace of the history
    /// (`history.` and what follows). Nothing was written.
    #[error("the record name is reserved for the chat history")]
    ReservedRecordName,
    /// A page read asked for no row, or for more rows than a page holds.
    #[error("the history page size is out of range")]
    PageSizeOutOfRange,
}
