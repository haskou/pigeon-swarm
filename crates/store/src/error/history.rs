// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history: its rows, its counters, its bounds and its page reads.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no message text, account, record name or index.

use pigeon_core::history::charge::Scope;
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
    /// A row would pass the bound of the conversation or of the profile, so
    /// nothing was written; the scope says which bound. Nothing is deleted to
    /// make room.
    #[error("the chat history is full")]
    HistoryFull(Scope),
    /// The cursor of a page read lies above the end of the conversation.
    #[error("the history cursor is above the end of the conversation")]
    CursorOutOfRange,
    /// The conversation holds as many messages as a counter can count.
    #[error("the chat history counter cannot be advanced")]
    HistoryCounterOverflow,
    /// A page read asked for no row, or for more rows than a page holds.
    #[error("the history page size is out of range")]
    PageSizeOutOfRange,
    /// The conversation holds no message at the place that was named: it was
    /// deleted, or it is a message of another conversation. Nothing was written.
    #[error("the conversation holds no message at this place")]
    MessageUnknown,
}
