// SPDX-License-Identifier: AGPL-3.0-only
//! A copy ends once and never returns to the queue: the negative control of
//! the forward-only state, and the refusals of every other move.

use pigeon_core::outbox::state::CopyKind;
use pigeon_core::outbox::state::{
    DeliveryState, DropReason, FailureReason, TransitionRefused, Trigger,
};
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{delivery_state, finish_in, head_of_line, terminal_record};

use super::support::{
    NOW, SEED_A, address, copy, enqueue, finished_rows, id, key, queued_rows, settings,
};
use crate::shared::Profile;

const ENDINGS: [(Trigger, DeliveryState); 8] = [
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

fn refused(from: Option<DeliveryState>, trigger: Trigger) -> StoreError {
    StoreError::Outbox(OutboxError::Transition(TransitionRefused { from, trigger }))
}

#[test]
fn each_ending_moves_a_queued_copy_to_its_terminal_state_and_drops_the_blob() {
    for (trigger, state) in ENDINGS {
        let profile = Profile::new();
        let device = address(SEED_A, 1, key());
        let all = settings(|_| {});
        enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();

        profile
            .database
            .transaction(|transaction| {
                finish_in(transaction, &all, &device, &id(1, 0), trigger, NOW + 5)
            })
            .unwrap();

        assert_eq!(
            delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
            Some(state)
        );
        let record = terminal_record(&profile.database, &device, &id(1, 0))
            .unwrap()
            .unwrap();
        assert_eq!((record.state(), record.finished_at()), (state, NOW + 5));
        assert_eq!(
            (
                queued_rows(&profile.database),
                finished_rows(&profile.database)
            ),
            (0, 1)
        );
        assert!(
            head_of_line(&profile.database, &device)
                .unwrap()
                .copy
                .is_none()
        );
    }
}

#[test]
fn a_finished_copy_never_returns_to_queued_and_the_same_insert_with_a_new_id_succeeds() {
    for (trigger, state) in ENDINGS {
        let profile = Profile::new();
        let device = address(SEED_A, 1, key());
        let all = settings(|_| {});
        enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
        profile
            .database
            .transaction(|transaction| {
                finish_in(transaction, &all, &device, &id(1, 0), trigger, NOW)
            })
            .unwrap();

        // The refusal: the name of a finished copy takes no queued row.
        assert_eq!(
            enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW + 1)),
            Err(refused(Some(state), Trigger::Sealed(CopyKind::Control))),
            "{state:?}"
        );
        assert_eq!(queued_rows(&profile.database), 0);
        // The negative control: the same insert with a new id is accepted.
        enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW + 1)).unwrap();
        assert_eq!(queued_rows(&profile.database), 1);
    }
}

#[test]
fn a_seal_over_a_queued_copy_of_the_same_name_is_refused() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    assert_eq!(
        enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW + 1)),
        Err(refused(
            Some(DeliveryState::Queued(CopyKind::Control)),
            Trigger::Sealed(CopyKind::Control)
        ))
    );
}

#[test]
fn a_copy_is_finished_once_and_a_finished_copy_does_not_move() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    let finish = |trigger| {
        profile.database.transaction(|transaction| {
            finish_in(transaction, &all, &device, &id(1, 0), trigger, NOW)
        })
    };
    finish(Trigger::Dropped(DropReason::Revoked)).unwrap();
    for (trigger, _) in ENDINGS {
        assert_eq!(
            finish(trigger),
            Err(refused(
                Some(DeliveryState::Dropped(DropReason::Revoked)),
                trigger
            ))
        );
    }
    // A revocation after Sent changes nothing.
    let sent = address(SEED_A, 2, key());
    enqueue(&profile.database, &all, &sent, &copy(id(2, 0), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &sent,
                &id(2, 0),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let late = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &sent,
            &id(2, 0),
            Trigger::Dropped(DropReason::Revoked),
            NOW,
        )
    });
    assert_eq!(
        late,
        Err(refused(
            Some(DeliveryState::Sent),
            Trigger::Dropped(DropReason::Revoked)
        ))
    );
    assert_eq!(
        delivery_state(&profile.database, &sent, &id(2, 0)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[test]
fn a_copy_that_was_never_queued_is_not_finished() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let result = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            Trigger::NodeAccepted,
            NOW,
        )
    });
    assert_eq!(result, Err(refused(None, Trigger::NodeAccepted)));
    assert_eq!(finished_rows(&profile.database), 0);
}

#[test]
fn a_trigger_that_does_not_end_a_copy_finishes_nothing() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    let retry = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            Trigger::RetryableOutcome,
            NOW,
        )
    });
    assert_eq!(retry, Err(StoreError::Outbox(OutboxError::NotAnEnding)));
    let seal = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            Trigger::Sealed(CopyKind::Control),
            NOW,
        )
    });
    assert_eq!(
        seal,
        Err(refused(
            Some(DeliveryState::Queued(CopyKind::Control)),
            Trigger::Sealed(CopyKind::Control)
        ))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[test]
fn a_failed_write_beside_the_finish_keeps_the_copy_queued() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    let failed: Result<(), StoreError> = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            Trigger::NodeAccepted,
            NOW,
        )?;
        Err(StoreError::StorageMissingOrPresent)
    });
    assert_eq!(failed, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    assert_eq!(finished_rows(&profile.database), 0);
}
