// SPDX-License-Identifier: AGPL-3.0-only
//! The stored counter of what the device signed (`publication.signed.v1`): the
//! bootstrap of a profile that has no record, the strict read of a damaged one
//! and the raise that keeping a publication makes. A real profile. The layout
//! and the rule that the counter only goes up are tested in `pigeon-core`.

use pigeon_core::registration::resign::SignedFloor;
use pigeon_store::error::{PrekeyError, StoreError};

use super::super::tests::{disk, publication};
use super::{SIGNED_FLOOR_RECORD_NAME, StoredFloor};
use crate::profile::{ProfileError, StoredRecord};

const fn floor(bundle_version: u64, batch_sequence: u64) -> SignedFloor {
    SignedFloor {
        bundle_version,
        batch_sequence,
    }
}

#[test]
fn a_profile_without_the_record_starts_from_the_bootstrap_it_is_given() {
    let disk = disk();

    let nothing = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    let kept = StoredFloor::read(&disk.profile, floor(1, 1)).unwrap();

    assert_eq!(nothing.floor, SignedFloor::NOTHING);
    assert_eq!(kept.floor, floor(1, 1));
}

#[test]
fn a_damaged_record_fails_the_read_and_is_not_taken_for_an_absent_one() {
    let disk = disk();
    disk.profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, b"not a floor")
        .unwrap();

    let outcome = StoredFloor::read(&disk.profile, floor(1, 1));

    assert!(matches!(
        outcome,
        Err(ProfileError::StoredRecordMalformed(
            StoredRecord::SignedFloor
        ))
    ));
}

#[test]
fn keeping_a_publication_writes_the_floor_of_what_it_signed() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);

    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();

    let stored = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    assert_eq!(stored.floor, floor(1, 1));
    assert!(
        disk.profile
            .database
            .get(SIGNED_FLOOR_RECORD_NAME)
            .unwrap()
            .is_some(),
        "the record is written, not only read as a bootstrap"
    );
}

#[test]
fn keeping_a_publication_again_does_not_lower_a_floor_that_was_raised() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    let stored = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    disk.profile
        .database
        .transaction(|transaction| stored.raise_in(transaction, floor(9, 12)))
        .unwrap();

    // A stale record is replaced by a publication signed at version 1.
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    let after = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    assert_eq!(after.floor, floor(9, 12));
}

#[test]
fn a_raise_whose_read_was_overtaken_fails_and_writes_nothing() {
    let disk = disk();
    let read = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    // Another writer inserts the record after the read: the insert of the raise
    // finds it taken.
    disk.profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, &floor(3, 3).encode())
        .unwrap();

    let outcome = disk
        .profile
        .database
        .transaction(|transaction| read.raise_in(transaction, floor(1, 1)));

    assert!(matches!(
        outcome,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    ));
    let stored = disk
        .profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();
    assert_eq!(SignedFloor::decode(&stored).unwrap(), floor(3, 3));
}

#[test]
fn a_raise_over_a_record_that_changed_after_the_read_fails_and_keeps_the_other_write() {
    let disk = disk();
    let first = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    disk.profile
        .database
        .transaction(|transaction| first.raise_in(transaction, floor(2, 2)))
        .unwrap();
    let read = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    disk.profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, &floor(5, 5).encode())
        .unwrap();

    let outcome = disk
        .profile
        .database
        .transaction(|transaction| read.raise_in(transaction, floor(3, 3)));

    assert!(matches!(
        outcome,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    ));
    let stored = disk
        .profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();
    assert_eq!(SignedFloor::decode(&stored).unwrap(), floor(5, 5));
}

#[test]
fn a_raise_that_does_not_lift_the_floor_fails_when_the_record_changed_after_the_read() {
    let disk = disk();
    let first = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    disk.profile
        .database
        .transaction(|transaction| first.raise_in(transaction, floor(2, 2)))
        .unwrap();
    let read = StoredFloor::read(&disk.profile, SignedFloor::NOTHING).unwrap();
    disk.profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, &floor(5, 5).encode())
        .unwrap();

    // The floor read is (2, 2), so a raise to (1, 1) lifts nothing; it still
    // compares the bytes it read, and the other writer's record wins.
    let outcome = disk
        .profile
        .database
        .transaction(|transaction| read.raise_in(transaction, floor(1, 1)));

    assert!(matches!(
        outcome,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    ));
    let stored = disk
        .profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();
    assert_eq!(SignedFloor::decode(&stored).unwrap(), floor(5, 5));
}
