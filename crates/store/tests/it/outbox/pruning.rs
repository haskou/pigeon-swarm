// SPDX-License-Identifier: AGPL-3.0-only
//! Finished records are status only: they leave by retention, by cap (the
//! oldest finished first) and when they are not canonical.

use std::time::Duration;

use pigeon_core::outbox::state::{Admission, DeliveryState, Trigger};
use pigeon_store::outbox::{delivery_state, enqueue_in, finish_in, prune_terminal_in};

use super::support::{NOW, SEED_A, address, copy, enqueue, finished_rows, id, key, settings};
use crate::shared::Profile;

fn finish(
    profile: &Profile,
    device: &pigeon_crypto::session::record::SessionRecordAddress,
    low: u8,
    at: u64,
) {
    let all = settings(|_| {});
    enqueue(&profile.database, &all, device, &copy(id(1, low), NOW)).unwrap();
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                device,
                &id(1, low),
                Trigger::NodeAccepted,
                at,
            )
        })
        .unwrap();
}

#[test]
fn a_record_past_its_retention_is_pruned_and_a_younger_one_stays() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let week = settings(|_| {});
    finish(&profile, &device, 0, NOW);
    finish(&profile, &device, 1, NOW + 100);

    let retention = week.terminal_retention().as_secs();
    let pruned = profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &week, NOW + retention))
        .unwrap();

    assert_eq!(pruned, 1);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        None
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[test]
fn the_retention_setting_is_the_one_that_decides() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    finish(&profile, &device, 0, NOW);
    let hour = settings(|values| values.terminal_retention = Duration::from_hours(1));
    let early = profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &hour, NOW + 3599))
        .unwrap();
    let on_time = profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &hour, NOW + 3600))
        .unwrap();
    assert_eq!((early, on_time), (0, 1));
}

#[test]
fn the_oldest_finished_records_go_first_when_the_cap_is_passed() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let capped = settings(|values| values.terminal_total = 256);
    // 258 copies, each finished one second after the one before, in one transaction.
    profile
        .database
        .transaction(|transaction| {
            for number in 0..258_u16 {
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
            Ok::<(), pigeon_store::error::StoreError>(())
        })
        .unwrap();

    assert_eq!(
        finished_rows(&profile.database),
        256,
        "the cap holds at every finish"
    );
    for gone in [0_u16, 1] {
        let [high, low] = gone.to_be_bytes();
        assert_eq!(
            delivery_state(&profile.database, &device, &id(high, low)).unwrap(),
            None
        );
    }
    let [high, low] = 257_u16.to_be_bytes();
    assert_eq!(
        delivery_state(&profile.database, &device, &id(high, low)).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[test]
fn a_finish_at_the_cap_prunes_nothing_and_only_the_explicit_prune_applies_the_retention() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let capped = settings(|values| values.terminal_total = 256);
    let late = NOW + capped.terminal_retention().as_secs() + 10;
    profile
        .database
        .transaction(|transaction| {
            // 255 records that are all past their retention at `late`, then the
            // 256th finish: the count is exactly the cap.
            for number in 0..256_u16 {
                let [high, low] = number.to_be_bytes();
                enqueue_in(
                    transaction,
                    &capped,
                    &device,
                    &copy(id(high, low), NOW),
                    Admission::Control,
                )?;
                let finished_at = if number == 255 { late } else { NOW };
                finish_in(
                    transaction,
                    &capped,
                    &device,
                    &id(high, low),
                    Trigger::NodeAccepted,
                    finished_at,
                )?;
            }
            Ok::<(), pigeon_store::error::StoreError>(())
        })
        .unwrap();
    assert_eq!(finished_rows(&profile.database), 256);

    let pruned = profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &capped, late))
        .unwrap();
    assert_eq!((pruned, finished_rows(&profile.database)), (255, 1));
}
