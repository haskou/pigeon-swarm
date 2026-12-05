// SPDX-License-Identifier: AGPL-3.0-only
//! Every row of the table, and a refusal for every pair that is not one.

use super::*;

const TERMINALS: [DeliveryState; 7] = [
    DeliveryState::Sent,
    DeliveryState::Failed(FailureReason::Expired),
    DeliveryState::Failed(FailureReason::Unreachable),
    DeliveryState::Dropped(DropReason::Revoked),
    DeliveryState::Dropped(DropReason::AccountSealed),
    DeliveryState::Dropped(DropReason::DeviceNotActive),
    DeliveryState::Dropped(DropReason::ContactGone),
];

const ENDING_TRIGGERS: [(Trigger, DeliveryState); 7] = [
    (Trigger::NodeAccepted, DeliveryState::Sent),
    (
        Trigger::AgeLimit,
        DeliveryState::Failed(FailureReason::Expired),
    ),
    (
        Trigger::CustodianRefused,
        DeliveryState::Failed(FailureReason::Unreachable),
    ),
    (
        Trigger::Revoked,
        DeliveryState::Dropped(DropReason::Revoked),
    ),
    (
        Trigger::DeviceNotActive,
        DeliveryState::Dropped(DropReason::DeviceNotActive),
    ),
    (
        Trigger::AccountSealed,
        DeliveryState::Dropped(DropReason::AccountSealed),
    ),
    (
        Trigger::ContactGone,
        DeliveryState::Dropped(DropReason::ContactGone),
    ),
];

fn refused(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    Err(TransitionRefused { from, trigger })
}

#[test]
fn a_seal_with_no_copy_queues_it() {
    assert_eq!(
        transition(None, Trigger::Sealed),
        Ok(Some(DeliveryState::Queued))
    );
}

#[test]
fn a_retryable_outcome_keeps_a_queued_copy_queued() {
    assert_eq!(
        transition(Some(DeliveryState::Queued), Trigger::RetryableOutcome),
        Ok(Some(DeliveryState::Queued))
    );
}

#[test]
fn each_ending_trigger_ends_a_queued_copy_in_its_own_terminal_state() {
    for (trigger, expected) in ENDING_TRIGGERS {
        assert_eq!(
            transition(Some(DeliveryState::Queued), trigger),
            Ok(Some(expected)),
            "{trigger:?}"
        );
    }
}

#[test]
fn pruning_removes_each_terminal_record() {
    for terminal in TERMINALS {
        assert_eq!(
            transition(Some(terminal), Trigger::Pruned),
            Ok(None),
            "{terminal:?}"
        );
    }
}

#[test]
fn a_terminal_state_never_moves_to_another_state_or_back_to_queued() {
    let others = ENDING_TRIGGERS
        .iter()
        .map(|(trigger, _)| *trigger)
        .chain([Trigger::Sealed, Trigger::RetryableOutcome]);
    for trigger in others {
        for terminal in TERMINALS {
            assert_eq!(
                transition(Some(terminal), trigger),
                refused(Some(terminal), trigger),
                "{terminal:?} {trigger:?}"
            );
        }
    }
}

#[test]
fn a_dropped_copy_never_returns_to_queued_by_a_new_seal_of_its_name() {
    for reason in [
        DropReason::Revoked,
        DropReason::AccountSealed,
        DropReason::DeviceNotActive,
        DropReason::ContactGone,
    ] {
        let dropped = Some(DeliveryState::Dropped(reason));
        assert_eq!(
            transition(dropped, Trigger::Sealed),
            refused(dropped, Trigger::Sealed)
        );
    }
}

#[test]
fn a_seal_over_a_queued_copy_is_refused() {
    assert_eq!(
        transition(Some(DeliveryState::Queued), Trigger::Sealed),
        refused(Some(DeliveryState::Queued), Trigger::Sealed)
    );
}

#[test]
fn a_queued_copy_is_never_pruned() {
    assert_eq!(
        transition(Some(DeliveryState::Queued), Trigger::Pruned),
        refused(Some(DeliveryState::Queued), Trigger::Pruned)
    );
}

#[test]
fn every_trigger_but_a_seal_is_refused_when_there_is_no_copy() {
    let triggers = ENDING_TRIGGERS
        .iter()
        .map(|(trigger, _)| *trigger)
        .chain([Trigger::RetryableOutcome, Trigger::Pruned]);
    for trigger in triggers {
        assert_eq!(
            transition(None, trigger),
            refused(None, trigger),
            "{trigger:?}"
        );
    }
}

#[test]
fn only_queued_is_not_terminal() {
    assert!(!DeliveryState::Queued.is_terminal());
    for terminal in TERMINALS {
        assert!(terminal.is_terminal(), "{terminal:?}");
    }
}

#[test]
fn each_drop_reason_names_the_trigger_that_drops_for_it() {
    for reason in [
        DropReason::Revoked,
        DropReason::AccountSealed,
        DropReason::DeviceNotActive,
        DropReason::ContactGone,
    ] {
        assert_eq!(
            transition(Some(DeliveryState::Queued), reason.trigger()),
            Ok(Some(DeliveryState::Dropped(reason))),
            "{reason:?}"
        );
    }
}
