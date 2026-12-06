// SPDX-License-Identifier: AGPL-3.0-only
//! Every row of the table, and a refusal for every pair that is not one.

use super::*;

const QUEUED_CONTROL: DeliveryState = DeliveryState::Queued(CopyKind::Control);
const QUEUED_MESSAGE: DeliveryState = DeliveryState::Queued(CopyKind::Message);
const KINDS: [CopyKind; 2] = [CopyKind::Control, CopyKind::Message];

const TERMINALS: [DeliveryState; 9] = [
    DeliveryState::Sent,
    DeliveryState::Acknowledged,
    DeliveryState::Failed(FailureReason::Expired),
    DeliveryState::Failed(FailureReason::Unreachable),
    DeliveryState::Failed(FailureReason::Superseded),
    DeliveryState::Dropped(DropReason::Revoked),
    DeliveryState::Dropped(DropReason::AccountSealed),
    DeliveryState::Dropped(DropReason::DeviceNotActive),
    DeliveryState::Dropped(DropReason::ContactGone),
];

/// The triggers that end a queued copy of either kind in one terminal state.
const ENDING_TRIGGERS: [(Trigger, DeliveryState); 7] = [
    (
        Trigger::AgeLimit,
        DeliveryState::Failed(FailureReason::Expired),
    ),
    (
        Trigger::CustodianRefused,
        DeliveryState::Failed(FailureReason::Unreachable),
    ),
    (
        Trigger::Superseded,
        DeliveryState::Failed(FailureReason::Superseded),
    ),
    (
        Trigger::Dropped(DropReason::Revoked),
        DeliveryState::Dropped(DropReason::Revoked),
    ),
    (
        Trigger::Dropped(DropReason::DeviceNotActive),
        DeliveryState::Dropped(DropReason::DeviceNotActive),
    ),
    (
        Trigger::Dropped(DropReason::AccountSealed),
        DeliveryState::Dropped(DropReason::AccountSealed),
    ),
    (
        Trigger::Dropped(DropReason::ContactGone),
        DeliveryState::Dropped(DropReason::ContactGone),
    ),
];

/// Every trigger but the prune.
fn moving_triggers() -> impl Iterator<Item = Trigger> {
    ENDING_TRIGGERS.iter().map(|(trigger, _)| *trigger).chain([
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message),
        Trigger::RetryableOutcome,
        Trigger::NodeAccepted,
        Trigger::Acknowledged,
    ])
}

fn refused(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    Err(TransitionRefused { from, trigger })
}

#[test]
fn a_seal_with_no_copy_queues_it_with_its_kind() {
    for kind in KINDS {
        assert_eq!(
            transition(None, Trigger::Sealed(kind)),
            Ok(Some(DeliveryState::Queued(kind)))
        );
    }
}

#[test]
fn a_retryable_outcome_keeps_a_queued_copy_queued_with_its_kind() {
    for queued in [QUEUED_CONTROL, QUEUED_MESSAGE] {
        assert_eq!(
            transition(Some(queued), Trigger::RetryableOutcome),
            Ok(Some(queued))
        );
    }
}

#[test]
fn a_node_that_takes_a_control_copy_ends_it_as_sent() {
    assert_eq!(
        transition(Some(QUEUED_CONTROL), Trigger::NodeAccepted),
        Ok(Some(DeliveryState::Sent))
    );
}

#[test]
fn a_node_that_takes_a_message_copy_moves_it_to_await_its_acknowledgement() {
    assert_eq!(
        transition(Some(QUEUED_MESSAGE), Trigger::NodeAccepted),
        Ok(Some(DeliveryState::AwaitingAck))
    );
}

#[test]
fn each_ending_trigger_ends_a_queued_copy_of_either_kind_in_its_own_terminal_state() {
    for (trigger, expected) in ENDING_TRIGGERS {
        assert_eq!(trigger.ends_any_queued(), Some(expected), "{trigger:?}");
        for queued in [QUEUED_CONTROL, QUEUED_MESSAGE] {
            assert_eq!(
                transition(Some(queued), trigger),
                Ok(Some(expected)),
                "{queued:?} {trigger:?}"
            );
        }
    }
}

#[test]
fn a_trigger_whose_move_depends_on_the_kind_ends_no_queued_copy_by_itself() {
    for trigger in [
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message),
        Trigger::RetryableOutcome,
        Trigger::NodeAccepted,
        Trigger::Acknowledged,
        Trigger::Pruned,
    ] {
        assert_eq!(trigger.ends_any_queued(), None, "{trigger:?}");
    }
}

#[test]
fn an_acknowledgement_ends_a_copy_awaiting_it_as_acknowledged() {
    assert_eq!(
        transition(Some(DeliveryState::AwaitingAck), Trigger::Acknowledged),
        Ok(Some(DeliveryState::Acknowledged))
    );
}

#[test]
fn an_acknowledgement_of_no_copy_changes_nothing() {
    assert_eq!(
        transition(None, Trigger::Acknowledged),
        refused(None, Trigger::Acknowledged)
    );
}

#[test]
fn an_acknowledgement_of_a_queued_copy_changes_nothing() {
    for queued in [QUEUED_CONTROL, QUEUED_MESSAGE] {
        assert_eq!(
            transition(Some(queued), Trigger::Acknowledged),
            refused(Some(queued), Trigger::Acknowledged)
        );
    }
}

#[test]
fn a_repeated_or_late_acknowledgement_of_a_finished_copy_changes_nothing() {
    for terminal in TERMINALS {
        assert_eq!(
            transition(Some(terminal), Trigger::Acknowledged),
            refused(Some(terminal), Trigger::Acknowledged),
            "{terminal:?}"
        );
    }
}

#[test]
fn a_copy_awaiting_its_acknowledgement_moves_only_by_the_acknowledgement_or_the_delete_of_its_contact()
 {
    let awaiting = Some(DeliveryState::AwaitingAck);
    let moves = [
        Trigger::Acknowledged,
        Trigger::Dropped(DropReason::ContactGone),
    ];
    for trigger in moving_triggers()
        .filter(|trigger| !moves.contains(trigger))
        .chain([Trigger::Pruned])
    {
        assert_eq!(
            transition(awaiting, trigger),
            refused(awaiting, trigger),
            "{trigger:?}"
        );
    }
}

#[test]
fn the_delete_of_its_contact_ends_a_copy_awaiting_its_acknowledgement_as_dropped() {
    assert_eq!(
        transition(
            Some(DeliveryState::AwaitingAck),
            Trigger::Dropped(DropReason::ContactGone)
        ),
        Ok(Some(DeliveryState::Dropped(DropReason::ContactGone)))
    );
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
    for trigger in moving_triggers() {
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
        for kind in KINDS {
            assert_eq!(
                transition(dropped, Trigger::Sealed(kind)),
                refused(dropped, Trigger::Sealed(kind))
            );
        }
    }
}

#[test]
fn a_seal_over_a_queued_or_awaiting_copy_is_refused() {
    for held in [QUEUED_CONTROL, QUEUED_MESSAGE, DeliveryState::AwaitingAck] {
        for kind in KINDS {
            assert_eq!(
                transition(Some(held), Trigger::Sealed(kind)),
                refused(Some(held), Trigger::Sealed(kind)),
                "{held:?} {kind:?}"
            );
        }
    }
}

#[test]
fn a_queued_copy_is_never_pruned() {
    for queued in [QUEUED_CONTROL, QUEUED_MESSAGE] {
        assert_eq!(
            transition(Some(queued), Trigger::Pruned),
            refused(Some(queued), Trigger::Pruned)
        );
    }
}

#[test]
fn every_trigger_but_a_seal_is_refused_when_there_is_no_copy() {
    let triggers = moving_triggers()
        .filter(|trigger| !matches!(trigger, Trigger::Sealed(_)))
        .chain([Trigger::Pruned]);
    for trigger in triggers {
        assert_eq!(
            transition(None, trigger),
            refused(None, trigger),
            "{trigger:?}"
        );
    }
}

#[test]
fn only_a_queued_copy_and_one_awaiting_its_acknowledgement_are_not_terminal() {
    assert!(!QUEUED_CONTROL.is_terminal());
    assert!(!QUEUED_MESSAGE.is_terminal());
    assert!(!DeliveryState::AwaitingAck.is_terminal());
    for terminal in TERMINALS {
        assert!(terminal.is_terminal(), "{terminal:?}");
    }
}

#[test]
fn an_acknowledgement_is_admitted_as_a_control_copy_and_a_text_as_a_message_copy() {
    assert_eq!(Admission::Message.kind(), CopyKind::Message);
    assert_eq!(Admission::Control.kind(), CopyKind::Control);
    assert_eq!(Admission::Acknowledgement.kind(), CopyKind::Control);
}
