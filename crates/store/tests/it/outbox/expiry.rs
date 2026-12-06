// SPDX-License-Identifier: AGPL-3.0-only
//! The age limit of the copies of one account, which needs no node and no active holder: every
//! queued copy of the account that is past the limit ends as `Failed(Expired)` under every
//! address of its range, and the room it held is free again.

use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::CopyKind;
use pigeon_core::outbox::state::{Admission, DeliveryState, FailureReason};
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{check_room, delivery_state, expire_account_in};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, account, address, copy, enqueue, finished_rows, id, key,
    queued_rows, settings,
};
use crate::shared::Profile;

const EXPIRED: DeliveryState = DeliveryState::Failed(FailureReason::Expired);

/// Seven days and one hour: past the default age limit of seven days.
const OLD: u64 = NOW - 7 * 24 * 3600 - 3600;

/// Small caps: 16 per device, 16 per account, 32 in total.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
    })
}

#[test]
fn every_over_age_copy_of_the_account_ends_under_every_address_and_no_other_copy_does() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (active_key, unlisted_key) = (key(), key());
    // Two devices of the account, and a key that no list names any more.
    let (one, two, unlisted) = (
        address(SEED_A, 1, active_key),
        address(SEED_A, 2, active_key),
        address(SEED_A, 3, unlisted_key),
    );
    let other_account = address(SEED_B, 1, active_key);
    for (device, message, at) in [
        (&one, id(1, 0), OLD),
        (&one, id(1, 1), NOW),
        (&two, id(2, 0), OLD),
        (&unlisted, id(3, 0), OLD),
        (&other_account, id(4, 0), OLD),
    ] {
        enqueue(&profile.database, &all, device, &copy(message, at)).unwrap();
    }

    let expired = profile
        .database
        .transaction(|transaction| expire_account_in(transaction, &all, &account(SEED_A), NOW))
        .unwrap();

    assert_eq!(expired, 3);
    for (device, message) in [(&one, id(1, 0)), (&two, id(2, 0)), (&unlisted, id(3, 0))] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(EXPIRED)
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 1)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control)),
        "a copy inside its age stays"
    );
    assert_eq!(
        delivery_state(&profile.database, &other_account, &id(4, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control)),
        "another account is not touched"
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
fn a_copy_one_second_inside_its_age_limit_stays_and_one_at_the_limit_ends() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let limit = all.max_age().as_secs();
    enqueue(
        &profile.database,
        &all,
        &device,
        &copy(id(1, 0), NOW - limit + 1),
    )
    .unwrap();
    enqueue(
        &profile.database,
        &all,
        &device,
        &copy(id(1, 1), NOW - limit),
    )
    .unwrap();

    let expired = profile
        .database
        .transaction(|transaction| expire_account_in(transaction, &all, &account(SEED_A), NOW))
        .unwrap();

    assert_eq!(expired, 1);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        Some(EXPIRED)
    );
}

#[test]
fn contacts_whose_copies_expired_no_longer_fill_the_total_cap() {
    let profile = Profile::new();
    let caps = small();
    // Two accounts hold sixteen over-age copies each: the total of 32 is full.
    for (seed, byte) in [(SEED_A, 1), (SEED_B, 2)] {
        let key = key();
        for low in 0..16 {
            let device = address(seed, low / 2 + 1, key);
            enqueue(&profile.database, &caps, &device, &copy(id(byte, low), OLD)).unwrap();
        }
    }
    let third = address(SEED_C, 1, key());
    assert_eq!(
        check_room(&profile.database, &caps, &third, Admission::Control),
        Err(StoreError::Outbox(OutboxError::OutboxFull(CapKind::Total)))
    );

    for seed in [SEED_A, SEED_B] {
        profile
            .database
            .transaction(|transaction| expire_account_in(transaction, &caps, &account(seed), NOW))
            .unwrap();
    }

    assert_eq!(
        check_room(&profile.database, &caps, &third, Admission::Control),
        Ok(())
    );
    enqueue(&profile.database, &caps, &third, &copy(id(9, 0), NOW)).unwrap();
    assert_eq!(queued_rows(&profile.database), 1);
}
