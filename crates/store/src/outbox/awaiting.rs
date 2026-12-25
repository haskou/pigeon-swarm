// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a message copy a node took, which waits for the end-to-end
//! acknowledgement of its receiver (ADR 0021 section 2.6.2): no blob, ever.
//!
//! Format 2, exactly 76 bytes: the format byte, the message id (16), the
//! attempt byte (`0x01` first, `0x02` re-seal: only a message copy waits), the
//! route byte of the copy (`0x01` mailbox put, `0x02` intro), the time a node
//! took it and the time it is due (`u64` big-endian each, unix seconds), the
//! history index of its text (`u64` big-endian) and the base key of the session
//! state it was sealed on (33, canonical). Anything else is not a record; an
//! older format has no reader. It is never pruned: only a move of the state
//! table ends it.

use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId,
    attempt::Attempt,
    settings::OutboxSettings,
    state::{CopyKind, Round},
    timing::AckWait,
};
use pigeon_core::record::RecordReader;
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;

use super::copy::{QueuedCopy, ROUTE_INTRO, ROUTE_MAILBOX};
use super::state_key::StateBaseKey;

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 2;

/// The exact length of a record.
pub(super) const LENGTH: usize = 1 + MESSAGE_ID_LEN + 1 + 1 + 8 + 8 + 8 + BASE_KEY_BYTES;

/// What an awaiting record says without the state of its copy, for the reads that return no key:
/// the check of a key is a curve operation, and one page of a conversation reads thousands of
/// records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AwaitingFacts {
    id: MessageId,
    attempt: Attempt,
    round: Round,
    route: u8,
    wait: AckWait,
}

impl AwaitingFacts {
    /// The facts of the message copy `id`, `attempt` of its message, sent by the route of `route`
    /// (a route byte of a queued copy), which waits as `wait` says; `None` for a control attempt or
    /// a route byte that is not one.
    fn new(id: MessageId, attempt: Attempt, route: u8, wait: AckWait) -> Option<Self> {
        let CopyKind::Message(round) = attempt.kind() else {
            return None;
        };
        let known_route = route == ROUTE_MAILBOX || route == ROUTE_INTRO;
        known_route.then_some(Self {
            id,
            attempt,
            round,
            route,
            wait,
        })
    }

    /// The facts and the unchecked bytes of the state of a stored value, or `None` for a value
    /// that breaks any other rule of the layout: the length is checked before any field is read.
    fn read(value: &[u8]) -> Option<(Self, [u8; BASE_KEY_BYTES])> {
        let mut reader = RecordReader::open_exact(value, FORMAT, LENGTH).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let attempt_byte = reader.u8().ok()?;
        let route = reader.u8().ok()?;
        let wait = AckWait {
            sent_at: reader.u64().ok()?,
            due_at: reader.u64().ok()?,
        };
        let attempt = Attempt::from_parts(attempt_byte, reader.u64().ok()?)?;
        let state = reader.array::<BASE_KEY_BYTES>().ok()?;
        reader.finish().ok()?;
        Some((Self::new(id, attempt, route, wait)?, state))
    }

    /// The facts a stored value holds. Every rule of the layout applies but the canonical form of
    /// the state, which only [`AwaitingRecord::decode`] checks.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        Self::read(value).map(|(facts, _state)| facts)
    }

    /// The identity of the copy.
    pub(super) const fn id(&self) -> &MessageId {
        &self.id
    }

    /// Which attempt of its message the copy was, with the history row of its text.
    pub(super) const fn attempt(&self) -> Attempt {
        self.attempt
    }

    /// The stored value of these facts and the bytes `state` of the state of the copy.
    fn encode(&self, state: &[u8; BASE_KEY_BYTES]) -> Vec<u8> {
        let mut out = Vec::with_capacity(LENGTH);
        out.push(FORMAT);
        out.extend_from_slice(self.id.as_bytes());
        out.push(self.attempt.as_byte());
        out.push(self.route);
        out.extend_from_slice(&self.wait.sent_at.to_be_bytes());
        out.extend_from_slice(&self.wait.due_at.to_be_bytes());
        out.extend_from_slice(&self.attempt.history_index().to_be_bytes());
        out.extend_from_slice(state);
        out
    }

    /// Which seal of its text the copy was.
    pub(super) const fn round(&self) -> Round {
        self.round
    }

    /// When a node took the copy and when it is due.
    pub(super) const fn wait(&self) -> AckWait {
        self.wait
    }
}

/// A message copy a node took, awaiting its acknowledgement. Public data: no
/// secret key, no address, no blob; its `Debug` output shows no byte of the base key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitingRecord {
    facts: AwaitingFacts,
    state: StateBaseKey,
}

impl AwaitingRecord {
    /// The record of the queued message copy `copy` that a node takes at `now`: it keeps the state
    /// the copy was sealed on, and `settings` fix now when it is due. `None` for a control copy.
    pub(super) fn of_taken(copy: &QueuedCopy, settings: &OutboxSettings, now: u64) -> Option<Self> {
        let CopyKind::Message(round) = copy.attempt().kind() else {
            return None;
        };
        let facts = AwaitingFacts::new(
            *copy.id(),
            copy.attempt(),
            copy.route().byte(),
            settings.ack_wait(round, copy.enqueued_at(), now),
        )?;
        let state = copy.state()?;
        Some(Self { facts, state })
    }

    /// The identity of the copy.
    #[must_use]
    pub const fn id(&self) -> &MessageId {
        self.facts.id()
    }

    /// Which attempt of its message the copy was, with the history row of its
    /// text.
    #[must_use]
    pub const fn attempt(&self) -> Attempt {
        self.facts.attempt()
    }

    /// Which seal of its text the copy was.
    #[must_use]
    pub const fn round(&self) -> Round {
        self.facts.round()
    }

    /// Whether the copy went by the intro queue (else by a mailbox put).
    #[must_use]
    pub const fn went_by_intro(&self) -> bool {
        self.facts.route == ROUTE_INTRO
    }

    /// When a node took the copy and when it is due: as fixed when the node took it, or sooner for
    /// a copy of the first round that a new session state made due.
    #[must_use]
    pub const fn wait(&self) -> AckWait {
        self.facts.wait()
    }

    /// The base key of the session state the copy was sealed on.
    #[must_use]
    pub const fn state(&self) -> StateBaseKey {
        self.state
    }

    /// The stored value.
    pub(super) fn encode(&self) -> Vec<u8> {
        self.facts.encode(self.state.as_bytes())
    }

    /// The record a stored value holds, or `None` for a value that is not
    /// exactly one: the length is checked before any field is read.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        let (facts, state) = AwaitingFacts::read(value)?;
        let state = StateBaseKey::from_bytes(&state).ok()?;
        Some(Self { facts, state })
    }
}

/// The stored value `value` with its copy due at `now` (unix seconds) or before, as it was, or
/// `None` for one that no new session state moves: no copy of the first round, or one sealed on
/// another state than `sealed_on`. The time a node took the copy stays, and the key of the state is
/// copied as it is, with no check.
pub(super) fn due_at_the_latest(
    value: &[u8],
    sealed_on: Option<&StateBaseKey>,
    now: u64,
) -> Option<Vec<u8>> {
    let (mut facts, state) = AwaitingFacts::read(value)?;
    let moves = facts.round == Round::First
        && sealed_on.is_none_or(|sealed_on| *sealed_on.as_bytes() == state);
    moves.then(|| {
        facts.wait.due_at = facts.wait.due_at.min(now);
        facts.encode(&state)
    })
}

#[cfg(test)]
mod tests;
