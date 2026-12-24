// SPDX-License-Identifier: AGPL-3.0-only
//! A message copy a node took awaits its acknowledgement in its own record,
//! which no prune removes; an acknowledgement moves only that record of its
//! session address and id, and anything else it names changes nothing. The
//! awaiting caps refuse a new message copy before its seal and never a control
//! copy.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, Round, Trigger};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::database::Database;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{
    QueuedCopy, Route, SealedBlob, acknowledge_in, awaiting_record, check_room, delivery_state,
    finish_in, prune_terminal_in, state_of_copy,
};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, address, copy, enqueue, finished_rows, id, key, queued_rows,
    settings,
};
use crate::shared::Profile;

/// A first message copy of `id`, queued at `at`, whose history row is `index`.
fn message(id: pigeon_core::outbox::MessageId, at: u64, index: u64) -> QueuedCopy {
    QueuedCopy::new(
        id,
        at,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: index,
        },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

fn awaiting_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.s.v1.").unwrap().len()
}

fn accept(
    database: &Database,
    settings: &OutboxSettings,
    device: &SessionRecordAddress,
    copy_id: &pigeon_core::outbox::MessageId,
    at: u64,
) {
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                settings,
                device,
                copy_id,
                Trigger::NodeAccepted,
                at,
            )
        })
        .unwrap();
}

/// Queues and sends a message copy, so it awaits its acknowledgement.
fn sent_message(
    database: &Database,
    settings: &OutboxSettings,
    device: &SessionRecordAddress,
    copy_id: pigeon_core::outbox::MessageId,
) {
    enqueue(database, settings, device, &message(copy_id, NOW, 7)).unwrap();
    accept(database, settings, device, &copy_id, NOW + 5);
}

fn acknowledge(
    database: &Database,
    device: &SessionRecordAddress,
    copy_id: &pigeon_core::outbox::MessageId,
) -> bool {
    database
        .transaction(|transaction| {
            acknowledge_in(transaction, &settings(|_| {}), device, copy_id, NOW + 9)
        })
        .unwrap()
}

#[test]
fn a_taken_message_copy_awaits_in_its_record_and_a_taken_control_copy_is_sent() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &message(id(1, 0), NOW, 7)).unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );

    accept(&profile.database, &all, &device, &id(1, 0), NOW + 5);
    accept(&profile.database, &all, &device, &id(1, 1), NOW + 6);

    assert_eq!(queued_rows(&profile.database), 0);
    assert_eq!(awaiting_rows(&profile.database), 1);
    assert_eq!(finished_rows(&profile.database), 1);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        Some(DeliveryState::Sent)
    );
    let name = profile.database.names_with_prefix("outbox.s.v1.").unwrap();
    assert_eq!(profile.database.get(&name[0]).unwrap().unwrap().len(), 76);
    let record = awaiting_record(&profile.database, &device, &id(1, 0))
        .unwrap()
        .unwrap();
    assert_eq!(record.id(), &id(1, 0));
    assert_eq!(record.attempt(), Attempt::First { history_index: 7 });
    assert_eq!(record.wait().sent_at, NOW + 5);
    assert_eq!(record.wait().due_at, NOW + 5 + all.reseal_wait().as_secs());
    assert_eq!(record.state(), SealedBlob::for_tests(&[]).state);
    assert!(!record.went_by_intro());
}

#[test]
fn an_awaiting_record_survives_every_prune() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    sent_message(&profile.database, &all, &device, id(1, 0));

    let far = NOW + 10 * all.terminal_retention().as_secs() + all.max_age().as_secs();
    profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &all, far))
        .unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
}

#[test]
fn an_acknowledgement_ends_the_awaiting_copy_of_its_address_once() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    sent_message(&profile.database, &all, &device, id(1, 0));

    assert!(acknowledge(&profile.database, &device, &id(1, 0)));

    assert_eq!(awaiting_rows(&profile.database), 0);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
    // The same acknowledgement again changes nothing.
    assert!(!acknowledge(&profile.database, &device, &id(1, 0)));
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
}

#[test]
fn an_acknowledgement_of_another_address_or_an_unknown_id_changes_nothing() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let other = address(SEED_B, 1, key());
    let all = settings(|_| {});
    sent_message(&profile.database, &all, &device, id(1, 0));

    assert!(!acknowledge(&profile.database, &other, &id(1, 0)));
    assert!(!acknowledge(&profile.database, &device, &id(9, 9)));

    assert_eq!(awaiting_rows(&profile.database), 1);
    assert_eq!(finished_rows(&profile.database), 0);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    assert_eq!(
        delivery_state(&profile.database, &other, &id(1, 0)).unwrap(),
        None
    );
    // The negative control: the right address moves it.
    assert!(acknowledge(&profile.database, &device, &id(1, 0)));
}

#[test]
fn an_acknowledgement_of_a_queued_or_finished_copy_changes_nothing() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &message(id(1, 0), NOW, 7)).unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    accept(&profile.database, &all, &device, &id(1, 1), NOW + 5);
    enqueue(&profile.database, &all, &device, &message(id(1, 2), NOW, 8)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &device,
                &id(1, 2),
                Trigger::AgeLimit,
                NOW + 6,
            )
        })
        .unwrap();

    for copy_id in [id(1, 0), id(1, 1), id(1, 2)] {
        let before = delivery_state(&profile.database, &device, &copy_id).unwrap();
        assert!(!acknowledge(&profile.database, &device, &copy_id));
        assert_eq!(
            delivery_state(&profile.database, &device, &copy_id).unwrap(),
            before
        );
    }
    assert_eq!(queued_rows(&profile.database), 1);
    assert_eq!(awaiting_rows(&profile.database), 0);
}

#[test]
fn a_move_that_ends_nothing_changes_no_row_even_when_the_caller_commits() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &message(id(1, 0), NOW, 7)).unwrap();

    // A retry keeps the copy queued, so it is no ending; the caller goes on
    // and commits its transaction.
    profile
        .database
        .transaction(|transaction| {
            let moved = finish_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                Trigger::RetryableOutcome,
                NOW + 1,
            );
            assert_eq!(moved, Err(OutboxError::NotAnEnding.into()));
            Ok::<(), StoreError>(())
        })
        .unwrap();

    assert_eq!(queued_rows(&profile.database), 1);
    assert_eq!(finished_rows(&profile.database), 0);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
        values.awaiting_per_account = 16;
        values.awaiting_total = 32;
    })
}

/// Sends `count` message copies to devices of `seed` that share one key, two
/// per device; returns the key.
fn fill_awaiting(database: &Database, seed: &[u8], count: u8) -> DeviceAuthPublicKey {
    let shared_key = key();
    for number in 0..count {
        let device = address(seed, number / 2 + 1, shared_key);
        let copy_id = id(seed[0], number);
        enqueue(database, &small(), &device, &message(copy_id, NOW, 1)).unwrap();
        accept(database, &small(), &device, &copy_id, NOW + 1);
    }
    shared_key
}

fn full(cap: CapKind) -> Result<(), StoreError> {
    Err(OutboxError::OutboxFull(cap).into())
}

#[test]
fn the_awaiting_caps_refuse_a_message_copy_before_its_seal_and_never_a_control_copy() {
    let profile = Profile::new();
    let key_a = fill_awaiting(&profile.database, SEED_A, 16);
    let next = address(SEED_A, 20, key());

    assert_eq!(
        check_room(&profile.database, &small(), &next, Admission::Message),
        full(CapKind::AwaitingAccount)
    );
    assert_eq!(
        enqueue(
            &profile.database,
            &small(),
            &next,
            &message(id(2, 0), NOW, 1)
        ),
        full(CapKind::AwaitingAccount)
    );
    assert_eq!(queued_rows(&profile.database), 0);
    check_room(&profile.database, &small(), &next, Admission::Control).unwrap();
    enqueue(&profile.database, &small(), &next, &copy(id(2, 1), NOW)).unwrap();

    fill_awaiting(&profile.database, SEED_B, 16);
    let third = address(SEED_C, 1, key());
    assert_eq!(
        check_room(&profile.database, &small(), &third, Admission::Message),
        full(CapKind::AwaitingTotal)
    );
    assert_eq!(
        enqueue(
            &profile.database,
            &small(),
            &third,
            &message(id(3, 0), NOW, 1)
        ),
        full(CapKind::AwaitingTotal)
    );

    // An acknowledgement frees the room of its account.
    let first = address(SEED_A, 1, key_a);
    assert!(acknowledge(&profile.database, &first, &id(SEED_A[0], 0)));
    check_room(&profile.database, &small(), &next, Admission::Message).unwrap();
}

#[test]
fn the_awaiting_records_of_an_account_reach_at_most_its_awaiting_cap_minus_one_plus_its_queued_cap()
{
    let profile = Profile::new();
    fill_awaiting(&profile.database, SEED_A, 15);
    // One below the awaiting cap, so every text copy is still taken; a node
    // that takes a queued copy is never refused.
    let device = address(SEED_A, 20, key());
    for number in 0..16 {
        enqueue(
            &profile.database,
            &small(),
            &device,
            &message(id(5, number), NOW, 1),
        )
        .unwrap();
    }
    for number in 0..16 {
        accept(
            &profile.database,
            &small(),
            &device,
            &id(5, number),
            NOW + 2,
        );
    }

    let bound = small().awaiting_per_account() - 1 + small().per_account();
    assert_eq!(awaiting_rows(&profile.database), bound as usize);
    assert_eq!(bound, 31);
    assert_eq!(
        check_room(&profile.database, &small(), &device, Admission::Message),
        full(CapKind::AwaitingAccount)
    );
}
