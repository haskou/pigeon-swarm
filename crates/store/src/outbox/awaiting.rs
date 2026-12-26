// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a message copy a node took, which waits for the end-to-end
//! acknowledgement of its receiver (ADR 0021 section 2.6.2): no blob, ever.
//!
//! Format 3, exact, no trailing byte, 78 to 332 bytes: the format byte, the
//! message id (16), the attempt byte (`0x01` first, `0x02` re-seal: only a
//! message copy waits), the reach byte (`0x01` the acknowledgement may arrive in
//! the network of the copy alone, `0x02` in any), the time a node took it and
//! the time it is due (`u64` big-endian each, unix seconds), the history index
//! of its text (`u64` big-endian), the base key of the session state it was
//! sealed on (33, canonical) and, behind a one-byte length (1 to 255), the id of
//! the network it was sent in. Anything else is not a record; an older format
//! has no reader. It is never pruned: only a move of the state table ends it.

use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId,
    attempt::Attempt,
    inbox_read::{AckPlace, AckReach},
    settings::OutboxSettings,
    state::{CopyKind, Round},
    timing::AckWait,
};
use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;

use super::copy::{QueuedCopy, put_short};
use super::state_key::StateBaseKey;

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 3;

/// The reach byte of a copy that is acknowledged in its own network alone.
const REACH_OWN_NETWORK: u8 = 0x01;

/// The reach byte of a copy of a message that had a copy by intro.
const REACH_EVERY_NETWORK: u8 = 0x02;

/// What an awaiting record says without the state of its copy, for the reads that return no key:
/// the check of a key is a curve operation, and one page of a conversation reads thousands of
/// records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AwaitingFacts {
    id: MessageId,
    attempt: Attempt,
    round: Round,
    ack_reach: AckReach,
    wait: AckWait,
    network: Vec<u8>,
}

impl AwaitingFacts {
    /// The facts of the message copy `id`, `attempt` of its message, sent in the network of `place`
    /// and acknowledged within its reach, which waits as `wait` says; `None` for a control attempt
    /// or a place with no network id.
    fn new(id: MessageId, attempt: Attempt, place: AckPlace<'_>, wait: AckWait) -> Option<Self> {
        let CopyKind::Message(round) = attempt.kind() else {
            return None;
        };
        (!place.network.is_empty()).then(|| Self {
            id,
            attempt,
            round,
            ack_reach: place.reach,
            wait,
            network: place.network.to_vec(),
        })
    }

    /// The facts and the unchecked bytes of the state of a stored value, or `None` for a value
    /// that breaks any other rule of the layout.
    fn read(value: &[u8]) -> Option<(Self, [u8; BASE_KEY_BYTES])> {
        let mut reader = RecordReader::open(value, FORMAT).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let attempt_byte = reader.u8().ok()?;
        let reach = match reader.u8().ok()? {
            REACH_OWN_NETWORK => AckReach::OwnNetwork,
            REACH_EVERY_NETWORK => AckReach::EveryNetwork,
            _ => return None,
        };
        let wait = AckWait {
            sent_at: reader.u64().ok()?,
            due_at: reader.u64().ok()?,
        };
        let attempt = Attempt::from_parts(attempt_byte, reader.u64().ok()?)?;
        let state = reader.array::<BASE_KEY_BYTES>().ok()?;
        let network = reader.prefixed_u8().ok()?;
        reader.finish().ok()?;
        let place = AckPlace { network, reach };
        Some((Self::new(id, attempt, place, wait)?, state))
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
        let mut out = RecordWriter::new(FORMAT);
        out.put(self.id.as_bytes());
        out.put_u8(self.attempt.as_byte());
        out.put_u8(match self.ack_reach {
            AckReach::OwnNetwork => REACH_OWN_NETWORK,
            AckReach::EveryNetwork => REACH_EVERY_NETWORK,
        });
        out.put_u64(self.wait.sent_at);
        out.put_u64(self.wait.due_at);
        out.put_u64(self.attempt.history_index());
        out.put(state);
        put_short(&mut out, &self.network);
        out.finish()
    }

    /// Which seal of its text the copy was.
    pub(super) const fn round(&self) -> Round {
        self.round
    }

    /// When a node took the copy and when it is due.
    pub(super) const fn wait(&self) -> AckWait {
        self.wait
    }

    /// The id bytes of the network the copy was sent in.
    pub(super) fn network(&self) -> &[u8] {
        &self.network
    }
}

/// A message copy a node took, awaiting its acknowledgement. Public data: no
/// secret key, no address, no blob; its `Debug` output shows no byte of the base key.
#[derive(Debug, Clone, PartialEq, Eq)]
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
            copy.ack_place(),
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

    /// Where the acknowledgement of the copy may arrive: the network it was sent in, and whether
    /// any other may hold it too.
    #[must_use]
    pub fn ack_place(&self) -> AckPlace<'_> {
        AckPlace {
            network: self.facts.network(),
            reach: self.facts.ack_reach,
        }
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
    /// exactly one.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        let (facts, state) = AwaitingFacts::read(value)?;
        let state = StateBaseKey::from_bytes(&state).ok()?;
        Some(Self { facts, state })
    }
}

/// The stored value `value` with its copy due at `now` (unix seconds) or before, as it was, or
/// `None` for one that no new session state moves: a copy of the re-sealed round, or one that was
/// not sealed on the state and sent in the network of `of`. The time a node took the copy stays,
/// and the key of the state is copied as it is, with no check.
pub(super) fn due_at_the_latest(
    value: &[u8],
    of: Option<(&StateBaseKey, &[u8])>,
    now: u64,
) -> Option<Vec<u8>> {
    let (mut facts, state) = AwaitingFacts::read(value)?;
    let moves = facts.round == Round::First
        && of.is_none_or(|(sealed_on, network)| {
            *sealed_on.as_bytes() == state && facts.network == network
        });
    moves.then(|| {
        facts.wait.due_at = facts.wait.due_at.min(now);
        facts.encode(&state)
    })
}

#[cfg(test)]
mod tests;
