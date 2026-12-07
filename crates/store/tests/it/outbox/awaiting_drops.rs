// SPDX-License-Identifier: AGPL-3.0-only
//! The copies that await their acknowledgement leave with the device, the key and the account
//! like the queued ones, and a drop that keeps the holders of a contact removes the others.

use pigeon_core::outbox::state::{DeliveryState, DropReason, Round};
use pigeon_store::error::StoreError;
use pigeon_store::outbox::{
    delivery_state, drop_address_in, drop_awaiting_outside_in, drop_key_in, drop_queued_for_account,
};

use super::support::{
    NOW, SEED_A, SEED_B, account, address, awaiting_first, awaiting_rows, copy, enqueue,
    finished_rows, id, key, key_prefix, queued_rows, settings,
};
use crate::shared::Profile;

const AWAITING: DeliveryState = DeliveryState::AwaitingAck(Round::First);

fn dropped(reason: DropReason) -> DeliveryState {
    DeliveryState::Dropped(reason)
}

#[test]
fn an_address_drop_ends_its_awaiting_copies_and_leaves_the_neighbours() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (device, neighbour) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 1);
    awaiting_first(&profile.database, &all, &neighbour, id(2, 0), NOW, 2);
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &all,
                &device,
                DropReason::DeviceNotActive,
                NOW + 1,
            )
        })
        .unwrap();

    assert_eq!(removed, 2, "one queued and one awaiting row");
    assert_eq!(awaiting_rows(&profile.database), 1);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(dropped(DropReason::DeviceNotActive))
    );
    assert_eq!(
        delivery_state(&profile.database, &neighbour, &id(2, 0)).unwrap(),
        Some(AWAITING)
    );
}

#[test]
fn a_key_drop_ends_the_awaiting_copies_under_every_device_id_of_the_key() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (revoked, other) = (key(), key());
    let (one, two) = (address(SEED_A, 1, revoked), address(SEED_A, 2, revoked));
    let kept = address(SEED_A, 1, other);
    awaiting_first(&profile.database, &all, &one, id(1, 0), NOW, 1);
    awaiting_first(&profile.database, &all, &two, id(2, 0), NOW, 2);
    awaiting_first(&profile.database, &all, &kept, id(3, 0), NOW, 3);

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_key_in(
                transaction,
                &all,
                &key_prefix(SEED_A, &revoked),
                DropReason::Revoked,
                NOW + 1,
            )
        })
        .unwrap();

    assert_eq!(removed, 2);
    for (device, message) in [(&one, id(1, 0)), (&two, id(2, 0))] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(dropped(DropReason::Revoked))
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &kept, &id(3, 0)).unwrap(),
        Some(AWAITING)
    );
}

#[test]
fn an_account_drop_ends_the_queued_and_the_awaiting_copies_of_every_device() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (one, two) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    let stranger = address(SEED_B, 1, key());
    awaiting_first(&profile.database, &all, &one, id(1, 0), NOW, 1);
    enqueue(&profile.database, &all, &two, &copy(id(2, 0), NOW)).unwrap();
    awaiting_first(&profile.database, &all, &stranger, id(3, 0), NOW, 3);

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_queued_for_account(
                transaction,
                &all,
                &account(SEED_A),
                DropReason::AccountSealed,
                NOW + 1,
            )
        })
        .unwrap();

    assert_eq!(removed, 2);
    assert_eq!(
        (
            queued_rows(&profile.database),
            awaiting_rows(&profile.database)
        ),
        (0, 1)
    );
    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 0)).unwrap(),
        Some(dropped(DropReason::AccountSealed))
    );
    assert_eq!(
        delivery_state(&profile.database, &two, &id(2, 0)).unwrap(),
        Some(dropped(DropReason::AccountSealed))
    );
    assert_eq!(
        delivery_state(&profile.database, &stranger, &id(3, 0)).unwrap(),
        Some(AWAITING)
    );
}

#[test]
fn the_copies_awaiting_under_an_address_the_contact_no_longer_holds_are_dropped() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (held, replaced, other_key) = (
        address(SEED_A, 1, key()),
        address(SEED_A, 2, key()),
        address(SEED_A, 1, key()),
    );
    let stranger = address(SEED_B, 1, key());
    for (device, message) in [
        (&held, id(1, 0)),
        (&replaced, id(2, 0)),
        (&other_key, id(3, 0)),
        (&stranger, id(4, 0)),
    ] {
        awaiting_first(&profile.database, &all, device, message, NOW, 1);
    }
    enqueue(&profile.database, &all, &replaced, &copy(id(2, 1), NOW)).unwrap();

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_awaiting_outside_in(
                transaction,
                &all,
                &account(SEED_A),
                std::slice::from_ref(&held),
                DropReason::DeviceNotActive,
                NOW + 1,
            )
        })
        .unwrap();

    assert_eq!(removed, 2, "the awaiting copies of the two other addresses");
    assert_eq!(
        delivery_state(&profile.database, &held, &id(1, 0)).unwrap(),
        Some(AWAITING)
    );
    for (device, message) in [(&replaced, id(2, 0)), (&other_key, id(3, 0))] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(dropped(DropReason::DeviceNotActive))
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &stranger, &id(4, 0)).unwrap(),
        Some(AWAITING),
        "another account is never read"
    );
    assert_eq!(
        queued_rows(&profile.database),
        1,
        "a queued copy is not its business"
    );
    assert_eq!(finished_rows(&profile.database), 2);
}

#[test]
fn a_drop_that_fails_leaves_the_awaiting_copy_awaiting() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 1);

    let result = profile.database.transaction(|transaction| {
        drop_awaiting_outside_in(
            transaction,
            &all,
            &account(SEED_A),
            &[],
            DropReason::ContactGone,
            NOW + 1,
        )?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert!(result.is_err());
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(AWAITING)
    );
}
