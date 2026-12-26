// SPDX-License-Identifier: AGPL-3.0-only
//! Every row of the table, and a refusal for every pair that is not one.

use super::*;

const PENDING: DeliveryState = DeliveryState::Pending;
const QUEUED_CONTROL: DeliveryState = DeliveryState::Queued(CopyKind::Control);
const QUEUED_FIRST: DeliveryState = DeliveryState::Queued(CopyKind::Message(Round::First));
const QUEUED_RESEAL: DeliveryState = DeliveryState::Queued(CopyKind::Message(Round::Reseal));
const AWAITING_FIRST: DeliveryState = DeliveryState::AwaitingAck(Round::First);
const AWAITING_RESEAL: DeliveryState = DeliveryState::AwaitingAck(Round::Reseal);
const QUEUED: [DeliveryState; 3] = [QUEUED_CONTROL, QUEUED_FIRST, QUEUED_RESEAL];
const QUEUED_MESSAGES: [DeliveryState; 2] = [QUEUED_FIRST, QUEUED_RESEAL];
const AWAITING: [DeliveryState; 2] = [AWAITING_FIRST, AWAITING_RESEAL];
const KINDS: [CopyKind; 3] = [
    CopyKind::Control,
    CopyKind::Message(Round::First),
    CopyKind::Message(Round::Reseal),
];

/// The kinds a new seal can have: the re-sealed round is never sealed from nothing.
const SEALED_KINDS: [CopyKind; 2] = [CopyKind::Control, CopyKind::Message(Round::First)];

/// The reasons a drop may carry.
const DROPS: [DropReason; 5] = [
    DropReason::Revoked,
    DropReason::AccountSealed,
    DropReason::DeviceNotActive,
    DropReason::ContactGone,
    DropReason::HistoryGone,
];

/// The reasons only the removal of this device and the end of the use of a network write.
const NO_DROP: [DropReason; 4] = [
    DropReason::OwnDeviceRemovedUnsent,
    DropReason::OwnDeviceRemovedQueued,
    DropReason::NetworkEndedUnsent,
    DropReason::NetworkEndedQueued,
];

const TERMINALS: [DeliveryState; 15] = [
    DeliveryState::Sent,
    DeliveryState::Acknowledged,
    DeliveryState::Failed(FailureReason::Expired),
    DeliveryState::Failed(FailureReason::Unreachable),
    DeliveryState::Failed(FailureReason::Unacknowledged),
    DeliveryState::Failed(FailureReason::Unanswered),
    DeliveryState::Dropped(DropReason::Revoked),
    DeliveryState::Dropped(DropReason::AccountSealed),
    DeliveryState::Dropped(DropReason::DeviceNotActive),
    DeliveryState::Dropped(DropReason::ContactGone),
    DeliveryState::Dropped(DropReason::HistoryGone),
    DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent),
    DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
    DeliveryState::Dropped(DropReason::NetworkEndedUnsent),
    DeliveryState::Dropped(DropReason::NetworkEndedQueued),
];

/// The triggers that end a queued copy of any kind in one terminal state: a
/// `HistoryGone` drop needs a text and is not among them.
const ENDING_TRIGGERS: [(Trigger, DeliveryState); 6] = [
    (
        Trigger::AgeLimit,
        DeliveryState::Failed(FailureReason::Expired),
    ),
    (
        Trigger::CustodianRefused,
        DeliveryState::Failed(FailureReason::Unreachable),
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

/// Every trigger, the prune last.
fn all_triggers() -> Vec<Trigger> {
    let mut triggers = vec![
        Trigger::Kept,
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message(Round::First)),
        Trigger::Sealed(CopyKind::Message(Round::Reseal)),
        Trigger::RetryableOutcome,
        Trigger::NodeAccepted,
        Trigger::Acknowledged,
        Trigger::AgeLimit,
        Trigger::CustodianRefused,
        Trigger::ResealDue,
        Trigger::Unconfirmed(Unconfirmed::Unacknowledged),
        Trigger::Unconfirmed(Unconfirmed::Unanswered),
        Trigger::Rerouted,
        Trigger::OwnDeviceRemoved,
        Trigger::NetworkEnded,
    ];
    triggers.extend(DROPS.map(Trigger::Dropped));
    triggers.extend(NO_DROP.map(Trigger::Dropped));
    triggers.push(Trigger::Pruned);
    triggers
}

type Row = (Option<DeliveryState>, Trigger, Option<DeliveryState>);

fn refused(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    Err(TransitionRefused { from, trigger })
}

/// Asserts that `trigger` is refused on every state of `states`.
fn assert_refused_on(states: &[DeliveryState], trigger: Trigger) {
    for state in states {
        assert_eq!(
            transition(Some(*state), trigger),
            refused(Some(*state), trigger),
            "{state:?} {trigger:?}"
        );
    }
}

/// What the removal of the own device ends each state in that is not final.
const REMOVAL_ENDS: [(DeliveryState, DeliveryState); 6] = [
    (
        PENDING,
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent),
    ),
    (
        QUEUED_CONTROL,
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
    ),
    (
        QUEUED_FIRST,
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
    ),
    (QUEUED_RESEAL, DeliveryState::Sent),
    (AWAITING_FIRST, DeliveryState::Sent),
    (AWAITING_RESEAL, DeliveryState::Sent),
];

/// What the end of the use of the network of a copy ends each state in that is not final.
const NETWORK_ENDS: [(DeliveryState, DeliveryState); 6] = [
    (
        PENDING,
        DeliveryState::Dropped(DropReason::NetworkEndedUnsent),
    ),
    (
        QUEUED_CONTROL,
        DeliveryState::Dropped(DropReason::NetworkEndedQueued),
    ),
    (
        QUEUED_FIRST,
        DeliveryState::Dropped(DropReason::NetworkEndedQueued),
    ),
    (QUEUED_RESEAL, DeliveryState::Sent),
    (AWAITING_FIRST, DeliveryState::Sent),
    (AWAITING_RESEAL, DeliveryState::Sent),
];

/// The rows of `trigger`, which ends each state as `ends` says.
fn ended_by(
    trigger: Trigger,
    ends: [(DeliveryState, DeliveryState); 6],
) -> impl Iterator<Item = Row> {
    ends.into_iter()
        .map(move |(held, ended)| (Some(held), trigger, Some(ended)))
}

/// The rows of the table: state, trigger, state after. Every other pair is refused.
fn rows() -> Vec<Row> {
    let mut rows: Vec<Row> = vec![(None, Trigger::Kept, Some(PENDING))];
    rows.push((
        Some(PENDING),
        Trigger::Sealed(CopyKind::Message(Round::First)),
        Some(QUEUED_FIRST),
    ));
    rows.push((Some(PENDING), Trigger::RetryableOutcome, Some(PENDING)));
    rows.push((
        Some(PENDING),
        Trigger::AgeLimit,
        Some(DeliveryState::Failed(FailureReason::Expired)),
    ));
    for reason in DROPS {
        rows.push((
            Some(PENDING),
            Trigger::Dropped(reason),
            Some(DeliveryState::Dropped(reason)),
        ));
    }
    for kind in SEALED_KINDS {
        rows.push((
            None,
            Trigger::Sealed(kind),
            Some(DeliveryState::Queued(kind)),
        ));
    }
    for queued in QUEUED {
        rows.push((Some(queued), Trigger::RetryableOutcome, Some(queued)));
        rows.push((Some(queued), Trigger::Rerouted, Some(queued)));
        for (trigger, ended) in ENDING_TRIGGERS {
            rows.push((Some(queued), trigger, Some(ended)));
        }
    }
    rows.push((
        Some(QUEUED_CONTROL),
        Trigger::NodeAccepted,
        Some(DeliveryState::Sent),
    ));
    rows.push((
        Some(QUEUED_FIRST),
        Trigger::NodeAccepted,
        Some(AWAITING_FIRST),
    ));
    rows.push((
        Some(QUEUED_RESEAL),
        Trigger::NodeAccepted,
        Some(AWAITING_RESEAL),
    ));
    rows.push((
        Some(QUEUED_RESEAL),
        Trigger::Acknowledged,
        Some(DeliveryState::Acknowledged),
    ));
    for queued in QUEUED_MESSAGES {
        rows.push((
            Some(queued),
            Trigger::Dropped(DropReason::HistoryGone),
            Some(DeliveryState::Dropped(DropReason::HistoryGone)),
        ));
    }
    for awaiting in AWAITING {
        rows.push((
            Some(awaiting),
            Trigger::Acknowledged,
            Some(DeliveryState::Acknowledged),
        ));
        for unconfirmed in [Unconfirmed::Unacknowledged, Unconfirmed::Unanswered] {
            rows.push((
                Some(awaiting),
                Trigger::Unconfirmed(unconfirmed),
                Some(DeliveryState::Failed(unconfirmed.reason())),
            ));
        }
        for reason in DROPS {
            rows.push((
                Some(awaiting),
                Trigger::Dropped(reason),
                Some(DeliveryState::Dropped(reason)),
            ));
        }
    }
    rows.push((
        Some(AWAITING_FIRST),
        Trigger::ResealDue,
        Some(QUEUED_RESEAL),
    ));
    rows.push((
        Some(AWAITING_FIRST),
        Trigger::AgeLimit,
        Some(DeliveryState::Failed(FailureReason::Expired)),
    ));
    rows.extend(ended_by(Trigger::OwnDeviceRemoved, REMOVAL_ENDS));
    rows.extend(ended_by(Trigger::NetworkEnded, NETWORK_ENDS));
    for terminal in TERMINALS {
        rows.push((Some(terminal), Trigger::Pruned, None));
    }
    rows
}

#[test]
fn every_pair_of_state_and_trigger_is_a_row_of_the_table_or_refused() {
    let rows = rows();
    let mut states: Vec<Option<DeliveryState>> = vec![None, Some(PENDING)];
    states.extend(QUEUED.map(Some));
    states.extend(AWAITING.map(Some));
    states.extend(TERMINALS.map(Some));
    for from in states {
        for trigger in all_triggers() {
            let row = rows
                .iter()
                .find(|(row_from, row_trigger, _)| *row_from == from && *row_trigger == trigger);
            let want = row.map_or_else(|| refused(from, trigger), |(_, _, to)| Ok(*to));
            assert_eq!(transition(from, trigger), want, "{from:?} {trigger:?}");
        }
    }
}

#[test]
fn the_table_has_no_duplicate_row() {
    let rows = rows();
    for (index, (from, trigger, _)) in rows.iter().enumerate() {
        let twin = rows[index + 1..]
            .iter()
            .any(|(other_from, other_trigger, _)| other_from == from && other_trigger == trigger);
        assert!(!twin, "{from:?} {trigger:?}");
    }
}

#[test]
fn a_seal_with_no_copy_queues_it_with_its_kind() {
    for kind in SEALED_KINDS {
        assert_eq!(
            transition(None, Trigger::Sealed(kind)),
            Ok(Some(DeliveryState::Queued(kind)))
        );
    }
}

#[test]
fn the_re_sealed_round_is_never_born_from_a_new_seal() {
    let trigger = Trigger::Sealed(CopyKind::Message(Round::Reseal));
    assert_eq!(transition(None, trigger), refused(None, trigger));
}

#[test]
fn a_retryable_outcome_keeps_a_queued_copy_queued_with_its_kind() {
    for queued in QUEUED {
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
fn a_node_that_takes_a_message_copy_moves_it_to_await_its_acknowledgement_in_its_round() {
    assert_eq!(
        transition(Some(QUEUED_FIRST), Trigger::NodeAccepted),
        Ok(Some(AWAITING_FIRST))
    );
    assert_eq!(
        transition(Some(QUEUED_RESEAL), Trigger::NodeAccepted),
        Ok(Some(AWAITING_RESEAL))
    );
}

#[test]
fn each_ending_trigger_ends_a_queued_copy_of_any_kind_in_its_own_terminal_state() {
    for (trigger, expected) in ENDING_TRIGGERS {
        assert_eq!(trigger.ends_any_queued(), Some(expected), "{trigger:?}");
        for queued in QUEUED {
            assert_eq!(
                transition(Some(queued), trigger),
                Ok(Some(expected)),
                "{queued:?} {trigger:?}"
            );
        }
    }
}

#[test]
fn a_drop_for_a_missing_text_ends_a_text_copy_and_never_a_control_copy() {
    let trigger = Trigger::Dropped(DropReason::HistoryGone);
    assert_eq!(trigger.ends_any_queued(), None);
    for queued in QUEUED_MESSAGES {
        assert_eq!(
            transition(Some(queued), trigger),
            Ok(Some(DeliveryState::Dropped(DropReason::HistoryGone)))
        );
    }
    assert_refused_on(&[QUEUED_CONTROL], trigger);
}

#[test]
fn a_trigger_whose_move_depends_on_the_kind_ends_no_queued_copy_by_itself() {
    for trigger in [
        Trigger::Kept,
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message(Round::First)),
        Trigger::RetryableOutcome,
        Trigger::NodeAccepted,
        Trigger::Acknowledged,
        Trigger::ResealDue,
        Trigger::Unconfirmed(Unconfirmed::Unanswered),
        Trigger::Rerouted,
        Trigger::OwnDeviceRemoved,
        Trigger::NetworkEnded,
        Trigger::Dropped(DropReason::OwnDeviceRemovedUnsent),
        Trigger::Dropped(DropReason::OwnDeviceRemovedQueued),
        Trigger::Dropped(DropReason::NetworkEndedUnsent),
        Trigger::Dropped(DropReason::NetworkEndedQueued),
        Trigger::Pruned,
    ] {
        assert_eq!(trigger.ends_any_queued(), None, "{trigger:?}");
    }
}

#[test]
fn the_copy_of_the_next_route_keeps_a_queued_copy_queued_as_what_it_is() {
    for queued in QUEUED {
        assert_eq!(
            transition(Some(queued), Trigger::Rerouted),
            Ok(Some(queued))
        );
    }
    assert_refused_on(&AWAITING, Trigger::Rerouted);
}

#[test]
fn an_acknowledgement_ends_a_copy_awaiting_it_as_acknowledged_in_either_round() {
    for awaiting in AWAITING {
        assert_eq!(
            transition(Some(awaiting), Trigger::Acknowledged),
            Ok(Some(DeliveryState::Acknowledged))
        );
    }
}

#[test]
fn an_acknowledgement_ends_a_queued_copy_of_the_re_sealed_round_and_of_no_other_kind() {
    assert_eq!(
        transition(Some(QUEUED_RESEAL), Trigger::Acknowledged),
        Ok(Some(DeliveryState::Acknowledged)),
        "a node took the first copy of the text"
    );
    assert_refused_on(&[QUEUED_CONTROL, QUEUED_FIRST], Trigger::Acknowledged);
}

#[test]
fn an_acknowledgement_of_no_copy_or_a_finished_one_changes_nothing() {
    assert_eq!(
        transition(None, Trigger::Acknowledged),
        refused(None, Trigger::Acknowledged)
    );
    assert_refused_on(&TERMINALS, Trigger::Acknowledged);
}

#[test]
fn only_the_first_round_goes_back_to_the_queue_and_it_does_so_as_the_re_sealed_round() {
    assert_eq!(
        transition(Some(AWAITING_FIRST), Trigger::ResealDue),
        Ok(Some(QUEUED_RESEAL))
    );
    assert_refused_on(&[AWAITING_RESEAL], Trigger::ResealDue);
    assert_refused_on(&QUEUED, Trigger::ResealDue);
    assert_refused_on(&TERMINALS, Trigger::ResealDue);
}

#[test]
fn the_first_round_ends_as_expired_at_its_age_limit_and_the_re_sealed_round_does_not() {
    assert_eq!(
        transition(Some(AWAITING_FIRST), Trigger::AgeLimit),
        Ok(Some(DeliveryState::Failed(FailureReason::Expired)))
    );
    assert_refused_on(&[AWAITING_RESEAL], Trigger::AgeLimit);
}

#[test]
fn a_copy_no_acknowledgement_answered_fails_with_the_reason_it_is_given_in_either_round() {
    for awaiting in AWAITING {
        assert_eq!(
            transition(
                Some(awaiting),
                Trigger::Unconfirmed(Unconfirmed::Unacknowledged)
            ),
            Ok(Some(DeliveryState::Failed(FailureReason::Unacknowledged)))
        );
        assert_eq!(
            transition(
                Some(awaiting),
                Trigger::Unconfirmed(Unconfirmed::Unanswered)
            ),
            Ok(Some(DeliveryState::Failed(FailureReason::Unanswered)))
        );
    }
}

#[test]
fn no_acknowledgement_is_nothing_to_a_queued_copy_a_finished_one_or_no_copy() {
    for unconfirmed in [Unconfirmed::Unacknowledged, Unconfirmed::Unanswered] {
        let trigger = Trigger::Unconfirmed(unconfirmed);
        assert_refused_on(&QUEUED, trigger);
        assert_refused_on(&TERMINALS, trigger);
        assert_eq!(transition(None, trigger), refused(None, trigger));
    }
}

#[test]
fn a_drop_ends_a_copy_awaiting_its_acknowledgement_for_each_reason() {
    for awaiting in AWAITING {
        for reason in DROPS {
            assert_eq!(
                transition(Some(awaiting), Trigger::Dropped(reason)),
                Ok(Some(DeliveryState::Dropped(reason))),
                "{awaiting:?} {reason:?}"
            );
        }
    }
}

#[test]
fn a_copy_awaiting_its_acknowledgement_does_not_move_by_a_node_a_retry_a_seal_or_a_custodian() {
    for trigger in [
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message(Round::First)),
        Trigger::RetryableOutcome,
        Trigger::NodeAccepted,
        Trigger::CustodianRefused,
        Trigger::Rerouted,
        Trigger::Pruned,
    ] {
        assert_refused_on(&AWAITING, trigger);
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
    for trigger in all_triggers()
        .into_iter()
        .filter(|trigger| *trigger != Trigger::Pruned)
    {
        assert_refused_on(&TERMINALS, trigger);
    }
}

#[test]
fn a_dropped_copy_never_returns_to_queued_by_a_new_seal_of_its_name() {
    for reason in DROPS {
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
    for kind in KINDS {
        assert_refused_on(&QUEUED, Trigger::Sealed(kind));
        assert_refused_on(&AWAITING, Trigger::Sealed(kind));
    }
}

#[test]
fn a_queued_copy_is_never_pruned() {
    assert_refused_on(&QUEUED, Trigger::Pruned);
}

#[test]
fn every_trigger_but_a_seal_and_a_keep_is_refused_when_there_is_no_copy() {
    for trigger in all_triggers()
        .into_iter()
        .filter(|trigger| !matches!(trigger, Trigger::Sealed(_) | Trigger::Kept))
    {
        assert_eq!(
            transition(None, trigger),
            refused(None, trigger),
            "{trigger:?}"
        );
    }
}

#[test]
fn only_a_pending_a_queued_and_an_awaiting_copy_are_not_terminal() {
    for held in [PENDING].into_iter().chain(QUEUED).chain(AWAITING) {
        assert!(!held.is_terminal(), "{held:?}");
    }
    for terminal in TERMINALS {
        assert!(terminal.is_terminal(), "{terminal:?}");
    }
}

#[test]
fn the_reason_of_a_failure_follows_the_grant_the_sender_holds() {
    assert_eq!(Unconfirmed::of_grant(true), Unconfirmed::Unacknowledged);
    assert_eq!(Unconfirmed::of_grant(false), Unconfirmed::Unanswered);
    assert_eq!(
        Unconfirmed::Unacknowledged.reason(),
        FailureReason::Unacknowledged
    );
    assert_eq!(Unconfirmed::Unanswered.reason(), FailureReason::Unanswered);
}

const ADMISSIONS: [Admission; 5] = [
    Admission::Message,
    Admission::Control,
    Admission::Acknowledgement,
    Admission::Continuation,
    Admission::Kept,
];

#[test]
fn an_admission_admits_exactly_four_of_the_fifteen_pairs_of_a_new_copy() {
    let admitted: Vec<(Admission, CopyKind)> = ADMISSIONS
        .into_iter()
        .flat_map(|admission| KINDS.into_iter().map(move |kind| (admission, kind)))
        .filter(|(admission, kind)| admission.admits_new_copy(*kind))
        .collect();

    assert_eq!(
        admitted,
        vec![
            (Admission::Message, CopyKind::Message(Round::First)),
            (Admission::Control, CopyKind::Control),
            (Admission::Acknowledgement, CopyKind::Control),
            (Admission::Kept, CopyKind::Message(Round::First)),
        ]
    );
    assert_eq!(ADMISSIONS.len() * KINDS.len(), 15);
}

#[test]
fn a_pending_text_moves_only_to_the_first_round_of_its_message_and_never_reaches_a_node() {
    assert_eq!(
        transition(
            Some(PENDING),
            Trigger::Sealed(CopyKind::Message(Round::First))
        ),
        Ok(Some(QUEUED_FIRST))
    );
    for trigger in [
        Trigger::Sealed(CopyKind::Control),
        Trigger::Sealed(CopyKind::Message(Round::Reseal)),
        Trigger::NodeAccepted,
        Trigger::Acknowledged,
        Trigger::CustodianRefused,
        Trigger::ResealDue,
        Trigger::Unconfirmed(Unconfirmed::Unacknowledged),
        Trigger::Rerouted,
        Trigger::Pruned,
        Trigger::Kept,
    ] {
        assert_refused_on(&[PENDING], trigger);
    }
}

#[test]
fn a_pending_text_ends_by_its_age_limit_or_by_a_drop_of_any_reason_and_a_retry_changes_nothing() {
    assert_eq!(
        transition(Some(PENDING), Trigger::AgeLimit),
        Ok(Some(DeliveryState::Failed(FailureReason::Expired)))
    );
    for reason in DROPS {
        assert_eq!(
            transition(Some(PENDING), Trigger::Dropped(reason)),
            Ok(Some(DeliveryState::Dropped(reason)))
        );
    }
    assert_eq!(
        transition(Some(PENDING), Trigger::RetryableOutcome),
        Ok(Some(PENDING))
    );
}

#[test]
fn only_a_keep_makes_a_pending_text_and_nothing_makes_one_over_an_existing_copy() {
    assert_eq!(transition(None, Trigger::Kept), Ok(Some(PENDING)));
    let states = QUEUED.into_iter().chain(AWAITING).chain(TERMINALS);
    for state in states {
        assert_refused_on(&[state], Trigger::Kept);
    }
}
