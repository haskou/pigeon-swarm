// SPDX-License-Identifier: AGPL-3.0-only
//! The range drops of a revocation and of a seal: exact bounds, one finished
//! record per canonical name, the blob gone with the drop, and the rollback of
//! a failed transaction.

use pigeon_core::outbox::state::CopyKind;
use pigeon_core::outbox::state::{Admission, DeliveryState, DropReason, Trigger};
use pigeon_store::error::StoreError;
use pigeon_store::outbox::{
    delivery_state, drop_address_in, drop_keys_in, drop_queued_for_account, enqueue_in, finish_in,
    head_of_line, terminal_record,
};

use super::support::{
    NOW, SEED_A, SEED_B, account, address, copy, enqueue, finished_rows, id, key, queued_rows,
    settings,
};
use crate::shared::Profile;

const REVOKED: DeliveryState = DeliveryState::Dropped(DropReason::Revoked);

#[test]
fn a_key_drop_removes_the_copies_under_both_device_ids_and_leaves_every_neighbour() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (revoked, neighbour_key) = (key(), key());
    let (one, two) = (address(SEED_A, 1, revoked), address(SEED_A, 2, revoked));
    let same_account_other_key = address(SEED_A, 1, neighbour_key);
    let other_account = address(SEED_B, 1, revoked);
    for (device, message) in [
        (&one, id(1, 0)),
        (&two, id(2, 0)),
        (&same_account_other_key, id(3, 0)),
        (&other_account, id(4, 0)),
    ] {
        enqueue(&profile.database, &all, device, &copy(message, NOW)).unwrap();
    }
    // A finished record of the revoked key is a neighbour of the range too.
    enqueue(&profile.database, &all, &one, &copy(id(1, 1), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            pigeon_store::outbox::finish_in(
                transaction,
                &all,
                &one,
                &id(1, 1),
                pigeon_core::outbox::state::Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();

    let removed = profile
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

    assert_eq!(removed, 2);
    for (device, message) in [(&one, id(1, 0)), (&two, id(2, 0))] {
        assert!(
            head_of_line(&profile.database, device, |_| false)
                .unwrap()
                .copy
                .is_none()
        );
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(REVOKED)
        );
        assert_eq!(
            terminal_record(&profile.database, device, &message)
                .unwrap()
                .unwrap()
                .finished_at(),
            NOW + 1
        );
    }
    for (device, message) in [
        (&same_account_other_key, id(3, 0)),
        (&other_account, id(4, 0)),
    ] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(DeliveryState::Queued(CopyKind::Control))
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 1)).unwrap(),
        Some(DeliveryState::Sent),
        "a finished record is untouched"
    );
    assert_eq!(
        (
            queued_rows(&profile.database),
            finished_rows(&profile.database)
        ),
        (2, 3)
    );
}

#[test]
fn an_address_drop_takes_exactly_that_address_and_not_id_12_for_id_1() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let shared = key();
    let (one, twelve) = (address(SEED_A, 1, shared), address(SEED_A, 12, shared));
    enqueue(&profile.database, &all, &one, &copy(id(1, 0), NOW)).unwrap();
    enqueue(&profile.database, &all, &twelve, &copy(id(12, 0), NOW)).unwrap();

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(transaction, &all, &one, DropReason::DeviceNotActive, NOW)
        })
        .unwrap();

    assert_eq!(removed, 1);
    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 0)).unwrap(),
        Some(DeliveryState::Dropped(DropReason::DeviceNotActive))
    );
    assert_eq!(
        delivery_state(&profile.database, &twelve, &id(12, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[test]
fn an_account_drop_takes_every_device_of_that_account_only_and_rollback_keeps_them() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (a_one, a_two) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    let b_one = address(SEED_B, 1, key());
    for (device, message) in [(&a_one, id(1, 0)), (&a_two, id(2, 0)), (&b_one, id(3, 0))] {
        enqueue(&profile.database, &all, device, &copy(message, NOW)).unwrap();
    }

    let rolled_back: Result<usize, StoreError> = profile.database.transaction(|transaction| {
        drop_queued_for_account(
            transaction,
            &all,
            &account(SEED_A),
            DropReason::AccountSealed,
            NOW,
        )?;
        Err(StoreError::StorageMissingOrPresent)
    });
    assert_eq!(rolled_back, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(
        (
            queued_rows(&profile.database),
            finished_rows(&profile.database)
        ),
        (3, 0)
    );

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_queued_for_account(
                transaction,
                &all,
                &account(SEED_A),
                DropReason::AccountSealed,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(removed, 2);
    for (device, message) in [(&a_one, id(1, 0)), (&a_two, id(2, 0))] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(DeliveryState::Dropped(DropReason::AccountSealed))
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &b_one, &id(3, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[test]
fn each_drop_reason_is_stored_with_its_own_terminal_state() {
    for reason in [
        DropReason::Revoked,
        DropReason::AccountSealed,
        DropReason::DeviceNotActive,
        DropReason::ContactGone,
    ] {
        let profile = Profile::new();
        let all = settings(|_| {});
        let device = address(SEED_A, 1, key());
        enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
        profile
            .database
            .transaction(|transaction| {
                drop_queued_for_account(transaction, &all, &account(SEED_A), reason, NOW)
            })
            .unwrap();
        assert_eq!(
            delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
            Some(DeliveryState::Dropped(reason))
        );
    }
}

#[test]
fn a_drop_removes_the_blob_with_it() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            drop_address_in(transaction, &all, &device, DropReason::Revoked, NOW)
        })
        .unwrap();
    let finished = profile.database.names_with_prefix("outbox.t.v1.").unwrap();
    let value = profile.database.get(&finished[0]).unwrap().unwrap();
    assert_eq!(value.len(), 27, "a finished record holds no blob");
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn a_drop_of_an_empty_range_removes_nothing_and_writes_nothing() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let removed = profile
        .database
        .transaction(|transaction| {
            drop_queued_for_account(
                transaction,
                &all,
                &account(SEED_A),
                DropReason::ContactGone,
                NOW,
            )
        })
        .unwrap();
    assert_eq!((removed, finished_rows(&profile.database)), (0, 0));
}

#[test]
fn a_drop_at_the_terminal_cap_keeps_exactly_the_cap_with_the_newest_and_leaves_no_queued_row() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let capped = settings(|values| values.terminal_total = 256);
    // 256 copies that finished one second apart: the finished records are at the cap.
    profile
        .database
        .transaction(|transaction| {
            for number in 0..256_u16 {
                let [high, low] = number.to_be_bytes();
                enqueue_in(
                    transaction,
                    &capped,
                    &device,
                    &copy(id(high, low), NOW),
                    Admission::Control,
                )?;
                finish_in(
                    transaction,
                    &capped,
                    &device,
                    &id(high, low),
                    Trigger::NodeAccepted,
                    NOW + u64::from(number),
                )?;
            }
            Ok::<(), StoreError>(())
        })
        .unwrap();
    assert_eq!(finished_rows(&profile.database), 256);
    for low in 0..3 {
        enqueue(&profile.database, &capped, &device, &copy(id(9, low), NOW)).unwrap();
    }

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &capped,
                &device,
                DropReason::Revoked,
                NOW + 1_000,
            )
        })
        .unwrap();

    assert_eq!(removed, 3);
    assert_eq!(queued_rows(&profile.database), 0);
    assert_eq!(finished_rows(&profile.database), 256);
    for low in 0..3 {
        assert_eq!(
            delivery_state(&profile.database, &device, &id(9, low)).unwrap(),
            Some(REVOKED),
            "the newest records are the dropped ones"
        );
    }
    // The three oldest finished records went to make room; the fourth stays.
    for gone in 0..3_u16 {
        let [high, low] = gone.to_be_bytes();
        assert_eq!(
            delivery_state(&profile.database, &device, &id(high, low)).unwrap(),
            None
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &device, &id(0, 3)).unwrap(),
        Some(DeliveryState::Sent)
    );
}
