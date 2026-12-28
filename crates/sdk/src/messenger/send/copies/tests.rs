// SPDX-License-Identifier: AGPL-3.0-only
//! The sdk-owned names of the outbox: each state, reason and cap of the lower crates maps to one
//! public name, and the id keeps its 16 bytes.

use pigeon_core::outbox::{
    MessageId as CoreMessageId,
    settings::CapKind,
    state::{CopyKind, DeliveryState as CoreState, DropReason, FailureReason, Round},
};

use super::{DeliveryState, DroppedReason, FailedReason, MessageId, OutboxCap};

#[test]
fn an_id_keeps_its_sixteen_bytes_through_the_core_type() {
    let id = MessageId::from_bytes([9; 16]);

    assert_eq!(id.as_bytes(), &[9; 16]);
    assert_eq!(id.to_core(), CoreMessageId::from_bytes([9; 16]));
    assert_eq!(MessageId::from_core(id.to_core()), id);
}

#[test]
fn every_state_of_the_core_has_one_public_name() {
    let table = [
        (CoreState::Queued(CopyKind::Control), DeliveryState::Queued),
        (
            CoreState::Queued(CopyKind::Message(Round::First)),
            DeliveryState::Queued,
        ),
        (
            CoreState::Queued(CopyKind::Message(Round::Reseal)),
            DeliveryState::Queued,
        ),
        (CoreState::Sent, DeliveryState::Sent),
        (CoreState::AwaitingAck(Round::First), DeliveryState::Sent),
        (CoreState::AwaitingAck(Round::Reseal), DeliveryState::Sent),
        (CoreState::Acknowledged, DeliveryState::Acknowledged),
        (
            CoreState::Failed(FailureReason::Expired),
            DeliveryState::Failed(FailedReason::Expired),
        ),
        (
            CoreState::Failed(FailureReason::Unreachable),
            DeliveryState::Failed(FailedReason::Unreachable),
        ),
        (
            CoreState::Failed(FailureReason::Unacknowledged),
            DeliveryState::Failed(FailedReason::Unacknowledged),
        ),
        (
            CoreState::Failed(FailureReason::Unanswered),
            DeliveryState::Failed(FailedReason::Unanswered),
        ),
        (
            CoreState::Dropped(DropReason::Revoked),
            DeliveryState::Dropped(DroppedReason::Revoked),
        ),
        (
            CoreState::Dropped(DropReason::AccountSealed),
            DeliveryState::Dropped(DroppedReason::AccountSealed),
        ),
        (
            CoreState::Dropped(DropReason::DeviceNotActive),
            DeliveryState::Dropped(DroppedReason::DeviceNotActive),
        ),
        (
            CoreState::Dropped(DropReason::ContactGone),
            DeliveryState::Dropped(DroppedReason::ContactGone),
        ),
        (
            CoreState::Dropped(DropReason::HistoryGone),
            DeliveryState::Dropped(DroppedReason::HistoryGone),
        ),
        (
            CoreState::Dropped(DropReason::OwnDeviceRemovedUnsent),
            DeliveryState::Dropped(DroppedReason::OwnDeviceRemovedUnsent),
        ),
        (
            CoreState::Dropped(DropReason::OwnDeviceRemovedQueued),
            DeliveryState::Dropped(DroppedReason::OwnDeviceRemovedQueued),
        ),
        (
            CoreState::Dropped(DropReason::NetworkEndedUnsent),
            DeliveryState::Dropped(DroppedReason::NetworkEndedUnsent),
        ),
        (
            CoreState::Dropped(DropReason::NetworkEndedQueued),
            DeliveryState::Dropped(DroppedReason::NetworkEndedQueued),
        ),
    ];

    for (core, public) in table {
        assert_eq!(DeliveryState::from_core(core), public, "{core:?}");
    }
}

#[test]
fn every_cap_of_the_core_has_one_public_name() {
    assert_eq!(OutboxCap::from(CapKind::Device), OutboxCap::Device);
    assert_eq!(OutboxCap::from(CapKind::Account), OutboxCap::Account);
    assert_eq!(OutboxCap::from(CapKind::Total), OutboxCap::Total);
    assert_eq!(OutboxCap::from(CapKind::Bytes), OutboxCap::Bytes);
    assert_eq!(
        OutboxCap::from(CapKind::AwaitingAccount),
        OutboxCap::AwaitingAccount
    );
    assert_eq!(
        OutboxCap::from(CapKind::AwaitingTotal),
        OutboxCap::AwaitingTotal
    );
    assert_eq!(
        OutboxCap::from(CapKind::AcknowledgementShare),
        OutboxCap::AcknowledgementShare
    );
}
