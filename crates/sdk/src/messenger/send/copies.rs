// SPDX-License-Identifier: AGPL-3.0-only
//! What a client reads of the durable outbox: the identity of a queued copy
//! and where it is in its life (ADR 0021 section 2.6.2).
//!
//! These are public data: a message id, a device id and a state. None carries a
//! key, a key hash, an address or a blob, and no type of a lower crate is part
//! of them. The rules and the rows are `pigeon_core::outbox` and
//! `pigeon_store::outbox`; the conversions below are the only way across.

use pigeon_core::outbox::{
    MESSAGE_ID_LEN, MessageId as CoreMessageId,
    settings::CapKind,
    state::{DeliveryState as CoreState, DropReason, FailureReason},
};

use crate::identifiers::DeviceId;

/// The identity of one queued copy of a message among the copies of its device:
/// 16 random bytes, never derived from the content. A send gives one per device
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
    reason = "the closed set of the three ways a copy fails, which a chat screen words one by one"
)]
pub enum FailedReason {
    /// The copy reached its age limit, or its age could not be proven.
    Expired,
    /// The node its route is bound to refused it for good.
    Unreachable,
    /// Replaced by the copy of the next route of the same send, which carries
    /// the message on with its own state; no node refused this one.
    Superseded,
}

/// Why a copy ended as [`DeliveryState::Dropped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the closed set of the four ways a copy is dropped, which a chat screen words one by one"
)]
pub enum DroppedReason {
    /// The key of the device was revoked.
    Revoked,
    /// The account was sealed.
    AccountSealed,
    /// The active holder of the device id is another key, or there is none.
    DeviceNotActive,
    /// The account of the copy is no contact any more.
    ContactGone,
}

/// Where a queued copy is in its life. A copy leaves `Queued` once and never
/// returns: a message sent again is a new copy with a new id. `Sent` means a
/// node took the copy, not that the recipient read it; `Acknowledged` means
/// the recipient's device opened it and said so, inside the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the five states of a copy (queued, sent, acknowledged, failed, dropped), which a chat screen words one by one"
)]
pub enum DeliveryState {
    /// Sealed and stored, not yet taken by a node: it is sent again, also after
    /// a restart.
    Queued,
    /// A node took the copy. A copy of a text stays here until the recipient's
    /// device acknowledges it.
    Sent,
    /// The recipient's device opened the copy of a text and acknowledged it.
    Acknowledged,
    /// The copy will never be sent.
    Failed(FailedReason),
    /// The copy was removed before a node took it.
    Dropped(DroppedReason),
}

impl DeliveryState {
    pub(crate) const fn from_core(state: CoreState) -> Self {
        match state {
            CoreState::Queued(_) => Self::Queued,
            CoreState::Sent | CoreState::AwaitingAck => Self::Sent,
            CoreState::Acknowledged => Self::Acknowledged,
            CoreState::Failed(FailureReason::Expired) => Self::Failed(FailedReason::Expired),
            CoreState::Failed(FailureReason::Unreachable) => {
                Self::Failed(FailedReason::Unreachable)
            }
            CoreState::Failed(FailureReason::Superseded) => Self::Failed(FailedReason::Superseded),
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
    /// Copies queued for one account.
    Account,
    /// Copies queued in total.
    Total,
    /// Bytes queued in total.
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
