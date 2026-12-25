// SPDX-License-Identifier: AGPL-3.0-only
//! The state of a copy read by its message id alone: it stays readable after
//! the key that held the device id was revoked or replaced, which the read by
//! address cannot give.

use pigeon_core::outbox::state::CopyKind;
use pigeon_core::outbox::state::{DeliveryState, DropReason, Trigger};
use pigeon_store::outbox::{
    delivery_state, drop_address_in, drop_keys_in, finish_in, prune_terminal_in, state_of_copy,
};

use super::support::{NOW, SEED_A, SEED_B, account, address, copy, enqueue, id, key, settings};
use crate::shared::Profile;

#[test]
fn a_queued_copy_reads_as_queued_and_an_unknown_id_reads_as_none() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    enqueue(
        &profile.database,
        &settings(|_| {}),
        &device,
        &copy(id(1, 0), NOW),
    )
    .unwrap();

    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    for unknown in [id(1, 1), id(0, 0), id(2, 0)] {
        assert_eq!(state_of_copy(&profile.database, &unknown).unwrap(), None);
    }
}

#[test]
fn a_copy_whose_key_was_revoked_reads_as_dropped_where_the_read_by_address_finds_nothing() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (revoked, successor) = (key(), key());
    let old_holder = address(SEED_A, 1, revoked);
    let new_holder = address(SEED_A, 1, successor);
    enqueue(&profile.database, &all, &old_holder, &copy(id(1, 0), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            drop_keys_in(
                transaction,
                &all,
                &account(SEED_A),
                &[revoked],
                DropReason::Revoked,
                NOW + 1,
            )
        })
        .unwrap();

    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
    assert_eq!(
        delivery_state(&profile.database, &new_holder, &id(1, 0)).unwrap(),
        None,
        "the read by the address of the holder of today is the gap this read closes"
    );
}

#[test]
fn a_copy_of_a_device_id_that_another_key_holds_now_reads_as_dropped() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (replaced, successor) = (key(), key());
    let old_holder = address(SEED_A, 2, replaced);
    enqueue(&profile.database, &all, &old_holder, &copy(id(2, 0), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &all,
                &old_holder,
                DropReason::DeviceNotActive,
                NOW + 1,
            )
        })
        .unwrap();
    // The device id now belongs to the successor, which queues its own copy.
    let new_holder = address(SEED_A, 2, successor);
    enqueue(
        &profile.database,
        &all,
        &new_holder,
        &copy(id(2, 1), NOW + 2),
    )
    .unwrap();

    assert_eq!(
        state_of_copy(&profile.database, &id(2, 0)).unwrap(),
        Some(DeliveryState::Dropped(DropReason::DeviceNotActive))
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(2, 1)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[test]
fn a_sent_copy_reads_as_sent_and_each_id_gets_its_own_record_among_two_accounts() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let shared = key();
    let (alice, bob) = (address(SEED_A, 1, shared), address(SEED_B, 1, shared));
    enqueue(&profile.database, &all, &alice, &copy(id(1, 0), NOW)).unwrap();
    enqueue(&profile.database, &all, &bob, &copy(id(1, 1), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &bob,
                &id(1, 1),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();

    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(1, 1)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[test]
fn a_pruned_record_reads_as_none() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let retention = all.terminal_retention().as_secs();
    profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &all, NOW + retention))
        .unwrap();

    assert_eq!(state_of_copy(&profile.database, &id(1, 0)).unwrap(), None);
}
