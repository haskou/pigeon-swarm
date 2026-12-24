// SPDX-License-Identifier: AGPL-3.0-only
//! Every cap refuses the next copy with `OutboxFull` and rolls its transaction
//! back; nothing queued is dropped to make room, and a drop is never blocked.

use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::Admission;
use pigeon_core::outbox::state::DropReason;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_store::database::Database;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{check_room, drop_address_in, enqueue_in, head_of_line};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, address, copy, copy_of_len, enqueue, id, key, queued_rows,
    settings,
};
use crate::shared::Profile;

const fn full(which: CapKind) -> StoreError {
    StoreError::Outbox(OutboxError::OutboxFull(which))
}

/// Small caps: 16 per device, 16 per account, 32 in total.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
    })
}

/// Fills `count` copies on the devices `1..` of `seed`, two per device.
fn fill(database: &Database, seed: &[u8], key: DeviceAuthPublicKey, count: u8) {
    for number in 0..count {
        let device = address(seed, number / 2 + 1, key);
        enqueue(database, &small(), &device, &copy(id(seed[0], number), NOW)).unwrap();
    }
}

#[test]
fn the_per_device_cap_refuses_the_next_copy_and_keeps_the_queued_ones() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..16 {
        enqueue(
            &profile.database,
            &small(),
            &device,
            &copy(id(1, low), NOW + u64::from(low)),
        )
        .unwrap();
    }
    assert_eq!(
        check_room(&profile.database, &small(), &device, Admission::Control),
        Err(full(CapKind::Device))
    );
    assert_eq!(
        enqueue(&profile.database, &small(), &device, &copy(id(1, 99), NOW)),
        Err(full(CapKind::Device))
    );
    assert_eq!(queued_rows(&profile.database), 16);
    let oldest = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(
        oldest.id(),
        &id(1, 0),
        "the oldest copy is not dropped to make room"
    );
}

#[test]
fn the_per_account_cap_refuses_a_copy_for_another_device_of_the_account() {
    let profile = Profile::new();
    let shared_key = key();
    fill(&profile.database, SEED_A, shared_key, 16);
    let other_device = address(SEED_A, 100, shared_key);
    assert_eq!(
        check_room(
            &profile.database,
            &small(),
            &other_device,
            Admission::Control
        ),
        Err(full(CapKind::Account))
    );
    assert_eq!(
        enqueue(
            &profile.database,
            &small(),
            &other_device,
            &copy(id(1, 99), NOW)
        ),
        Err(full(CapKind::Account))
    );
    // Another account is not affected by this account's backlog.
    enqueue(
        &profile.database,
        &small(),
        &address(SEED_B, 1, key()),
        &copy(id(2, 0), NOW),
    )
    .unwrap();
}

#[test]
fn the_total_cap_refuses_a_copy_for_an_account_below_its_own_cap() {
    let profile = Profile::new();
    fill(&profile.database, SEED_A, key(), 16);
    fill(&profile.database, SEED_B, key(), 16);
    let third = address(SEED_C, 1, key());
    assert_eq!(
        check_room(&profile.database, &small(), &third, Admission::Control),
        Err(full(CapKind::Total))
    );
    assert_eq!(
        enqueue(&profile.database, &small(), &third, &copy(id(3, 0), NOW)),
        Err(full(CapKind::Total))
    );
    assert_eq!(queued_rows(&profile.database), 32);
}

#[test]
fn the_byte_cap_counts_the_stored_values_and_refuses_the_copy_that_passes_it() {
    let profile = Profile::new();
    let shared_key = key();
    let largest = pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES as u64;
    let bytes_for_sixteen = settings(|values| values.bytes = 16 * largest);
    for number in 1..=16_u8 {
        let device = address(SEED_A, number, shared_key);
        enqueue(
            &profile.database,
            &bytes_for_sixteen,
            &device,
            &copy_of_len(
                id(1, number),
                NOW,
                pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES,
            ),
        )
        .unwrap();
    }
    let seventeenth = address(SEED_A, 17, shared_key);
    // The check before the seal counts names only; the size is checked inside.
    check_room(
        &profile.database,
        &bytes_for_sixteen,
        &seventeenth,
        Admission::Control,
    )
    .unwrap();
    // The largest value is a text by the longest network id: 16 control copies of the largest blob
    // by a one-byte id leave 16 x (254 + 33) = 4592 bytes under the cap. The value of such a copy
    // is its blob and 49 bytes of header.
    let enqueue_blob = |len: usize, low: u8| {
        enqueue(
            &profile.database,
            &bytes_for_sixteen,
            &seventeenth,
            &copy_of_len(id(1, low), NOW, len),
        )
    };
    let largest_blob = pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
    assert_eq!(enqueue_blob(largest_blob, 99), Err(full(CapKind::Bytes)));
    assert_eq!(
        enqueue_blob(4544, 98),
        Err(full(CapKind::Bytes)),
        "one byte over the cap"
    );
    // The refusal rolls the transaction back with what was written beside it.
    let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
        transaction.put_if_absent("beside.the.copy", b"seal")?;
        enqueue_in(
            transaction,
            &bytes_for_sixteen,
            &seventeenth,
            &copy_of_len(id(1, 95), NOW, 4544),
            Admission::Control,
        )
    });
    assert_eq!(refused, Err(full(CapKind::Bytes)));
    assert_eq!(profile.database.get("beside.the.copy").unwrap(), None);
    assert_eq!(queued_rows(&profile.database), 16);
    enqueue_blob(4543, 97).unwrap();
    assert_eq!(
        enqueue_blob(1, 96),
        Err(full(CapKind::Bytes)),
        "the cap is on bytes: it is reached exactly and nothing more fits"
    );
    assert_eq!(queued_rows(&profile.database), 17);
}

#[test]
fn a_refusal_in_the_transaction_rolls_back_the_writes_beside_it() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..16 {
        enqueue(&profile.database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
        transaction.put_if_absent("beside.the.copy", b"seal")?;
        enqueue_in(
            transaction,
            &small(),
            &device,
            &copy(id(1, 99), NOW),
            Admission::Control,
        )
    });
    assert_eq!(refused, Err(full(CapKind::Device)));
    assert_eq!(profile.database.get("beside.the.copy").unwrap(), None);
    assert_eq!(queued_rows(&profile.database), 16);
}

#[test]
fn a_copy_passed_by_the_check_before_the_seal_is_refused_when_another_enqueue_filled_the_cap() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..15 {
        enqueue(&profile.database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    check_room(&profile.database, &small(), &device, Admission::Control).unwrap();
    // A parallel send takes the last place between the check and the commit.
    enqueue(&profile.database, &small(), &device, &copy(id(1, 50), NOW)).unwrap();
    assert_eq!(
        enqueue(&profile.database, &small(), &device, &copy(id(1, 51), NOW)),
        Err(full(CapKind::Device))
    );
}

#[test]
fn a_full_outbox_never_blocks_a_drop() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..16 {
        enqueue(&profile.database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &small(),
                &device,
                DropReason::DeviceNotActive,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(removed, 16);
    enqueue(&profile.database, &small(), &device, &copy(id(1, 99), NOW)).unwrap();
}
