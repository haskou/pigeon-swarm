// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a message copy a node took, which waits for the end-to-end
//! acknowledgement of its receiver (ADR 0021 section 2.6.2): no blob, ever.
//!
//! Format 1, exactly 35 bytes: the format byte, the message id (16), the
//! attempt byte (`0x01` first, `0x02` re-seal: only a message copy waits), the
//! route byte of the copy (`0x01` mailbox put, `0x02` intro), the time a node
//! took it (`u64` big-endian, unix seconds) and the history index of its text
//! (`u64` big-endian). Anything else is not a record. It is never pruned: only
//! a move of the state table ends it.

use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId,
    attempt::Attempt,
    state::{CopyKind, Round},
};
use pigeon_core::record::RecordReader;

use super::copy::{ROUTE_INTRO, ROUTE_MAILBOX};

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The exact length of a record.
pub(super) const LENGTH: usize = 1 + MESSAGE_ID_LEN + 1 + 1 + 8 + 8;

/// A message copy a node took, awaiting its acknowledgement. Public data: no
/// key, no address, no blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitingRecord {
    id: MessageId,
    attempt: Attempt,
    round: Round,
    route: u8,
    sent_at: u64,
}

impl AwaitingRecord {
    /// The record of the message copy `id`, `attempt` of its message, sent by
    /// the route of `route` (a route byte of a queued copy) at `sent_at`; `None`
    /// for a control attempt or a route byte that is not one.
    pub(super) fn new(id: MessageId, attempt: Attempt, route: u8, sent_at: u64) -> Option<Self> {
        let CopyKind::Message(round) = attempt.kind() else {
            return None;
        };
        let known_route = route == ROUTE_MAILBOX || route == ROUTE_INTRO;
        known_route.then_some(Self {
            id,
            attempt,
            round,
            route,
            sent_at,
        })
    }

    /// The identity of the copy.
    #[must_use]
    pub const fn id(&self) -> &MessageId {
        &self.id
    }

    /// Which attempt of its message the copy was, with the history row of its
    /// text.
    #[must_use]
    pub const fn attempt(&self) -> Attempt {
        self.attempt
    }

    /// Which seal of its text the copy was.
    #[must_use]
    pub const fn round(&self) -> Round {
        self.round
    }

    /// Whether the copy went by the intro queue (else by a mailbox put).
    #[must_use]
    pub const fn went_by_intro(&self) -> bool {
        self.route == ROUTE_INTRO
    }

    /// When a node took the copy, in unix seconds.
    #[must_use]
    pub const fn sent_at(&self) -> u64 {
        self.sent_at
    }

    /// The stored value.
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LENGTH);
        out.push(FORMAT);
        out.extend_from_slice(self.id.as_bytes());
        out.push(self.attempt.as_byte());
        out.push(self.route);
        out.extend_from_slice(&self.sent_at.to_be_bytes());
        out.extend_from_slice(&self.attempt.history_index().to_be_bytes());
        out
    }

    /// The record a stored value holds, or `None` for a value that is not
    /// exactly one: the length is checked before any field is read.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        let mut reader = RecordReader::open_exact(value, FORMAT, LENGTH).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let attempt_byte = reader.u8().ok()?;
        let route = reader.u8().ok()?;
        let sent_at = reader.u64().ok()?;
        let attempt = Attempt::from_parts(attempt_byte, reader.u64().ok()?)?;
        reader.finish().ok()?;
        Self::new(id, attempt, route, sent_at)
    }
}

#[cfg(test)]
mod tests;
