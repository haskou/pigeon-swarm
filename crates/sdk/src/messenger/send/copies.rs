// SPDX-License-Identifier: AGPL-3.0-only
//! What a client reads of the durable outbox: the identity of a queued copy
//! and where it is in its life (ADR 0021 section 2.6.2).
//!
//! These are public data: a message id, a device id and a state. None carries a
//! key, a key hash, an address or a blob, and no type of a lower crate is part
//! of them. The rules and the rows are `pigeon_core::outbox` and
//! `pigeon_store::outbox`; the conversions below are the only way across.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId as CoreMessageId,
    settings::CapKind,
    state::{DeliveryState as CoreState, DropReason, FailureReason},
};

use pigeon_crypto::random::history_row_id::HISTORY_ROW_ID_LEN;

use crate::identifiers::DeviceId;

/// The message id: 16 random bytes drawn once when a text is first sent, never
/// derived from the content, and kept by every copy of that message (a re-seal,
/// the copy of the next route). A send gives one per device
/// it queued a copy for ([`SendReport::copies`](super::SendReport::copies)), and
/// [`Handle::outbox_state`](crate::Handle::outbox_state) reads its state by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId([u8; MESSAGE_ID_LEN]);

impl MessageId {
    /// The id of 16 bytes, as a report or a store gave them out.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MESSAGE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes of the id.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.0
    }

    pub(crate) const fn from_core(id: CoreMessageId) -> Self {
        Self(*id.as_bytes())
    }

    pub(crate) const fn to_core(self) -> CoreMessageId {
        CoreMessageId::from_bytes(self.0)
    }
}

/// The lasting id of one own row of the local chat history: 16 random bytes drawn once for a
/// sent message, stored in its history row and the same after a reopen. A send reports it
/// ([`SendReport::history_row`](super::SendReport::history_row)), every own row of a history page
/// carries it, and [`Handle::delivery_of_rows`](crate::Handle::delivery_of_rows) reads the
/// delivery of the message by it.
///
/// It is local data: it never leaves the device, is never part of a copy on the wire, is never
/// equal to the [`MessageId`] of a copy and is not the index of the row, so a row deleted and
/// replaced at its index answers for nothing. It has no conversion from or to a [`MessageId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HistoryRowId([u8; HISTORY_ROW_ID_LEN]);

impl HistoryRowId {
    /// The id of 16 bytes, as a report or a history page gave them out.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HISTORY_ROW_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes of the id.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HISTORY_ROW_ID_LEN] {
        &self.0
    }

    pub(crate) const fn from_core(id: RowId) -> Self {
        Self(*id.as_bytes())
    }

    pub(crate) const fn to_core(self) -> RowId {
        RowId::from_bytes(self.0)
    }
}

/// The copy a send queued for one device of the recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the two names of a copy: the device it is for and its id; a report compares them by value"
)]
pub struct QueuedCopyRef {
    /// The device the copy is for.
    pub device: DeviceId,
    /// The identity of the copy.
    pub id: MessageId,
}

/// Why a copy ended as [`DeliveryState::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the closed set of the four ways a copy fails, which a chat screen words one by one"
)]
pub enum FailedReason {
    /// The copy reached its age limit, or its age could not be proven.
    Expired,
    /// Every node it could go to refused it for good, or it held no text and nothing could take it:
    /// no usable grant for a `Put` copy, or no ticket or room for an intro copy.
    Unreachable,
    /// A node took the message and its second seal too, and the device never said it opened
    /// either: the message may be lost, and the user may send it again by hand. The sender holds
    /// a write grant of the account, so the account accepted it at some point.
    Unacknowledged,
    /// As [`FailedReason::Unacknowledged`], and the sender holds no write grant of the account:
    /// the message request was not answered yet. It is not shown as lost.
    Unanswered,
}

/// Why a copy ended as [`DeliveryState::Dropped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the closed set of the nine ways a copy is dropped, which a chat screen words one by one"
)]
pub enum DroppedReason {
    /// The key of the device the copy was for was revoked.
    Revoked,
    /// The account was sealed.
    AccountSealed,
    /// The active holder of the device id is another key, or there is none.
    DeviceNotActive,
    /// The account of the copy is no contact any more.
    ContactGone,
    /// The text of the copy is gone from the local chat history: nothing is left to send.
    HistoryGone,
    /// This device was removed from its account before the text was sealed: no node ever had it.
    OwnDeviceRemovedUnsent,
    /// This device was removed from its account while the copy was queued: no node said that it
    /// took the copy, and one may have.
    OwnDeviceRemovedQueued,
    /// The use of the network of the text ended on this device before any node had it.
    NetworkEndedUnsent,
    /// The use of the network of the copy ended on this device: no node said that it took the
    /// copy, and one may have.
    NetworkEndedQueued,
}

/// Where a queued copy is in its life. A copy leaves `Queued` once and never
/// returns: a message sent again by hand is a new message with a new id. `Sent` means a
/// node took the copy, not that the recipient read it; `Acknowledged` means
/// the recipient's device stored the text and said so, inside the session (ADR 0021 section 2.6.2,
/// "Acknowledged means stored").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the six states of a copy (pending, queued, sent, acknowledged, failed, dropped), which a chat screen words one by one"
)]
pub enum DeliveryState {
    /// Kept for a device whose keys have not arrived: nothing is sealed yet, and the text waits in
    /// the local history. It is sealed and queued once a node serves the keys, and ends as
    /// `Failed(Expired)` at the age limit, or as `Dropped` when the device, the contact or the
    /// text is gone, this device was removed from its account, or the use of its network ended
    /// here.
    Pending,
    /// Sealed and stored, not yet taken by a node: it is sent again, also after
    /// a restart.
    Queued,
    /// A node took the copy. A copy of a text stays here until the recipient's
    /// device acknowledges it. On a device that was removed from its account it stays here for
    /// good.
    Sent,
    /// The recipient's device stored the text of the copy and acknowledged it (ADR 0021 section
    /// 2.6.2, "Acknowledged means stored").
    Acknowledged,
    /// The copy will never be sent.
    Failed(FailedReason),
    /// The copy was removed, whether or not a node had taken it: a queued copy and a copy
    /// awaiting its acknowledgement are both dropped (ADR 0021 section 2.6.2).
    Dropped(DroppedReason),
}

impl DeliveryState {
    pub(crate) const fn from_core(state: CoreState) -> Self {
        match state {
            CoreState::Pending => Self::Pending,
            CoreState::Queued(_) => Self::Queued,
            CoreState::Sent | CoreState::AwaitingAck(_) => Self::Sent,
            CoreState::Acknowledged => Self::Acknowledged,
            CoreState::Failed(FailureReason::Expired) => Self::Failed(FailedReason::Expired),
            CoreState::Failed(FailureReason::Unreachable) => {
                Self::Failed(FailedReason::Unreachable)
            }
            CoreState::Failed(FailureReason::Unacknowledged) => {
                Self::Failed(FailedReason::Unacknowledged)
            }
            CoreState::Failed(FailureReason::Unanswered) => Self::Failed(FailedReason::Unanswered),
            CoreState::Dropped(DropReason::Revoked) => Self::Dropped(DroppedReason::Revoked),
            CoreState::Dropped(DropReason::AccountSealed) => {
                Self::Dropped(DroppedReason::AccountSealed)
            }
            CoreState::Dropped(DropReason::DeviceNotActive) => {
                Self::Dropped(DroppedReason::DeviceNotActive)
            }
            CoreState::Dropped(DropReason::ContactGone) => {
                Self::Dropped(DroppedReason::ContactGone)
            }
            CoreState::Dropped(DropReason::HistoryGone) => {
                Self::Dropped(DroppedReason::HistoryGone)
            }
            CoreState::Dropped(DropReason::OwnDeviceRemovedUnsent) => {
                Self::Dropped(DroppedReason::OwnDeviceRemovedUnsent)
            }
            CoreState::Dropped(DropReason::OwnDeviceRemovedQueued) => {
                Self::Dropped(DroppedReason::OwnDeviceRemovedQueued)
            }
            CoreState::Dropped(DropReason::NetworkEndedUnsent) => {
                Self::Dropped(DroppedReason::NetworkEndedUnsent)
            }
            CoreState::Dropped(DropReason::NetworkEndedQueued) => {
                Self::Dropped(DroppedReason::NetworkEndedQueued)
            }
        }
    }
}

/// Which cap of the outbox refused a new copy (`SdkError::OutboxFull`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the closed set of the seven caps of the outbox, which a client words one by one"
)]
pub enum OutboxCap {
    /// Copies queued for one device.
    Device,
    /// Queued copies, pending texts and unsent texts of one account.
    Account,
    /// Queued copies, pending texts and unsent texts in total.
    Total,
    /// Stored bytes of the queued copies, pending texts and unsent texts in total.
    Bytes,
    /// Texts of one account sent and awaiting their acknowledgement.
    AwaitingAccount,
    /// Texts sent and awaiting their acknowledgement, in total.
    AwaitingTotal,
    /// The share of the total cap the acknowledgements of received texts may
    /// take. An acknowledgement it refuses is dropped, so only that path meets
    /// it; a send of the user never does.
    AcknowledgementShare,
}

impl From<CapKind> for OutboxCap {
    fn from(kind: CapKind) -> Self {
        match kind {
            CapKind::Device => Self::Device,
            CapKind::Account => Self::Account,
            CapKind::Total => Self::Total,
            CapKind::Bytes => Self::Bytes,
            CapKind::AwaitingAccount => Self::AwaitingAccount,
            CapKind::AwaitingTotal => Self::AwaitingTotal,
            CapKind::AcknowledgementShare => Self::AcknowledgementShare,
        }
    }
}

#[cfg(test)]
mod tests;
