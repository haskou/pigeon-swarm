// SPDX-License-Identifier: AGPL-3.0-only
//! The finished record: what became of a copy, with no blob, ever.
//!
//! Format 1, exactly 27 bytes: the format byte, the message id (16), the
//! state byte (`0x02` sent, `0x03` failed, `0x04` dropped, `0x05`
//! acknowledged), the reason byte and the finish time (`u64` big-endian, unix
//! seconds). The reason byte is 0 for a sent and an acknowledged copy; for
//! failed and dropped it is one of the closed set below (ADR 0021 section
//! 2.6.2): failed 1 expired, 2 unreachable, 4 unacknowledged, 5 unanswered
//! (3 is never written and never read); dropped 1 revoked, 2 account sealed, 3
//! device not active, 4 contact gone, 5 history gone, 6 own device removed
//! before the seal, 7 own device removed while queued, 8 use of the network
//! ended before the seal, 9 use of the network ended while queued. Anything
//! else is not a record.

use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId,
    state::{DeliveryState, DropReason, FailureReason},
};
use pigeon_core::record::RecordReader;

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The exact length of a finished record.
const LENGTH: usize = 1 + MESSAGE_ID_LEN + 1 + 1 + 8;

const STATE_SENT: u8 = 0x02;
const STATE_FAILED: u8 = 0x03;
const STATE_DROPPED: u8 = 0x04;
const STATE_ACKNOWLEDGED: u8 = 0x05;

/// What became of one copy, as stored. Public data: no key, no address, no
/// blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalRecord {
    id: MessageId,
    state: DeliveryState,
    finished_at: u64,
}

impl TerminalRecord {
    /// The record of `id`, finished at `finished_at` in `state`, which must be
    /// terminal; the store builds one only from a state the table produced.
    pub(super) const fn new(id: MessageId, state: DeliveryState, finished_at: u64) -> Self {
        Self {
            id,
            state,
            finished_at,
        }
    }

    /// The identity of the copy.
    #[must_use]
    pub const fn id(&self) -> &MessageId {
        &self.id
    }

    /// The terminal state the copy ended in.
    #[must_use]
    pub const fn state(&self) -> DeliveryState {
        self.state
    }

    /// When the copy ended, in unix seconds.
    #[must_use]
    pub const fn finished_at(&self) -> u64 {
        self.finished_at
    }

    /// The stored value; `None` for a state that is not terminal.
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let (state, reason) = state_bytes(self.state)?;
        let mut out = Vec::with_capacity(LENGTH);
        out.push(FORMAT);
        out.extend_from_slice(self.id.as_bytes());
        out.push(state);
        out.push(reason);
        out.extend_from_slice(&self.finished_at.to_be_bytes());
        Some(out)
    }

    /// The record a stored value holds, or `None` for a value that is not
    /// exactly one: the length is checked before any field is read.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        let mut reader = RecordReader::open_exact(value, FORMAT, LENGTH).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let state = state_of_bytes(reader.u8().ok()?, reader.u8().ok()?)?;
        let finished_at = reader.u64().ok()?;
        reader.finish().ok()?;
        Some(Self::new(id, state, finished_at))
    }
}

/// The state byte and the reason byte of a terminal state.
#[deny(clippy::wildcard_enum_match_arm)]
const fn state_bytes(state: DeliveryState) -> Option<(u8, u8)> {
    match state {
        DeliveryState::Pending | DeliveryState::Queued(_) | DeliveryState::AwaitingAck(_) => None,
        DeliveryState::Sent => Some((STATE_SENT, 0)),
        DeliveryState::Acknowledged => Some((STATE_ACKNOWLEDGED, 0)),
        DeliveryState::Failed(FailureReason::Expired) => Some((STATE_FAILED, 1)),
        DeliveryState::Failed(FailureReason::Unreachable) => Some((STATE_FAILED, 2)),
        DeliveryState::Failed(FailureReason::Unacknowledged) => Some((STATE_FAILED, 4)),
        DeliveryState::Failed(FailureReason::Unanswered) => Some((STATE_FAILED, 5)),
        DeliveryState::Dropped(DropReason::Revoked) => Some((STATE_DROPPED, 1)),
        DeliveryState::Dropped(DropReason::AccountSealed) => Some((STATE_DROPPED, 2)),
        DeliveryState::Dropped(DropReason::DeviceNotActive) => Some((STATE_DROPPED, 3)),
        DeliveryState::Dropped(DropReason::ContactGone) => Some((STATE_DROPPED, 4)),
        DeliveryState::Dropped(DropReason::HistoryGone) => Some((STATE_DROPPED, 5)),
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent) => Some((STATE_DROPPED, 6)),
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued) => Some((STATE_DROPPED, 7)),
        DeliveryState::Dropped(DropReason::NetworkEndedUnsent) => Some((STATE_DROPPED, 8)),
        DeliveryState::Dropped(DropReason::NetworkEndedQueued) => Some((STATE_DROPPED, 9)),
    }
}

/// The terminal state of a state byte and a reason byte, `None` for a pair
/// outside the closed set of its state.
const fn state_of_bytes(state: u8, reason: u8) -> Option<DeliveryState> {
    match (state, reason) {
        (STATE_SENT, 0) => Some(DeliveryState::Sent),
        (STATE_ACKNOWLEDGED, 0) => Some(DeliveryState::Acknowledged),
        (STATE_FAILED, 1) => Some(DeliveryState::Failed(FailureReason::Expired)),
        (STATE_FAILED, 2) => Some(DeliveryState::Failed(FailureReason::Unreachable)),
        (STATE_FAILED, 4) => Some(DeliveryState::Failed(FailureReason::Unacknowledged)),
        (STATE_FAILED, 5) => Some(DeliveryState::Failed(FailureReason::Unanswered)),
        (STATE_DROPPED, 1) => Some(DeliveryState::Dropped(DropReason::Revoked)),
        (STATE_DROPPED, 2) => Some(DeliveryState::Dropped(DropReason::AccountSealed)),
        (STATE_DROPPED, 3) => Some(DeliveryState::Dropped(DropReason::DeviceNotActive)),
        (STATE_DROPPED, 4) => Some(DeliveryState::Dropped(DropReason::ContactGone)),
        (STATE_DROPPED, 5) => Some(DeliveryState::Dropped(DropReason::HistoryGone)),
        (STATE_DROPPED, 6) => Some(DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent)),
        (STATE_DROPPED, 7) => Some(DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued)),
        (STATE_DROPPED, 8) => Some(DeliveryState::Dropped(DropReason::NetworkEndedUnsent)),
        (STATE_DROPPED, 9) => Some(DeliveryState::Dropped(DropReason::NetworkEndedQueued)),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
