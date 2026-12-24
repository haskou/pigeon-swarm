// SPDX-License-Identifier: AGPL-3.0-only
//! The outbox of sealed copies: its rows, its caps and its state moves.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no record name, device address, message id or blob.

use pigeon_core::outbox::{settings::CapKind, state::TransitionRefused};
use thiserror::Error;

/// The outbox of sealed copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OutboxError {
    /// A cap of the outbox is reached: the new copy is refused, nothing is
    /// written and no queued copy is dropped to make room.
    #[error("the outbox is full")]
    OutboxFull(CapKind),
    /// The copy cannot be stored: an empty or oversized blob, or a route that
    /// does not match its custodian.
    #[error("the queued copy is not a copy the outbox stores")]
    CopyInvalid,
    /// The device address of a copy is not a canonical session address.
    #[error("the device address is not canonical")]
    AddressInvalid,
    /// A stored outbox row is not the canonical record of its name. It is
    /// never read as a copy or a state.
    #[error("an outbox record is malformed")]
    RecordMalformed,
    /// The delivery state table has no move for what was asked: a seal over a
    /// copy or a finished record of that name, a move out of a terminal state,
    /// or a finish of a copy that is not queued.
    #[error(transparent)]
    Transition(#[from] TransitionRefused),
    /// The device address already has a queued copy with the largest sequence
    /// (`u64::MAX`): the new copy is refused and nothing is written, because a
    /// wrapped sequence would put it before the older copies. The address
    /// takes copies again when its queue drains.
    #[error("the queue of the device address has no sequence left")]
    SequenceExhausted,
    /// A trigger that does not end a queued copy was given where one that
    /// ends it is needed.
    #[error("the trigger does not end a queued copy")]
    NotAnEnding,
    /// The delivery states of more messages than a history page holds were asked in one call:
    /// nothing is read.
    #[error("more delivery states were asked at once than a page holds")]
    TooManyIds,
    /// No unsent text has the id: it was deleted, or never stored. Nothing is changed.
    #[error("no unsent text has this id")]
    UnsentNotThere,
    /// The unsent text to replace belongs to another account. Nothing is changed.
    #[error("the unsent text belongs to another account")]
    UnsentOfAnotherAccount,
    /// The id of the unsent text to replace is the one of a sent message: its text is not stored a
    /// second time.
    #[error("the text is already a sent message")]
    UnsentAlreadySent,
}
