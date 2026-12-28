// SPDX-License-Identifier: AGPL-3.0-only
//! The stored counter of what the device signed (`publication.signed.v1`): a
//! missing record is damage except for the first keep, the strict read of a
//! damaged one and the raise that keeping a publication makes. A real profile.
//! The layout and the rule that the counter only goes up are tested in
//! `pigeon-core`.

use pigeon_core::registration::resign::SignedFloor;
use pigeon_platform::clock::ManualClock;
use pigeon_store::error::{PrekeyError, StoreError};

use super::super::tests::{disk, floor, held_now, publication};
use super::{SIGNED_FLOOR_RECORD_NAME, StoredFloor};
use crate::profile::{
    ProfileError, StoredRecord,
    pending_publication::{PublicationState, custody::LEDGER_RECORD_NAME},
};

#[test]
fn a_missing_counter_is_damage_for_every_read_but_the_first_keep() {
    let disk = disk();

    let first_keep = StoredFloor::read_for_keep(&disk.profile, None).unwrap();
    let read = StoredFloor::read(&disk.profile);

    assert_eq!(first_keep.floor, SignedFloor::NOTHING);
    assert!(matches!(read, Err(ProfileError::RecordMissing)));
}

#[test]
fn a_keep_over_a_kept_publication_with_no_counter_writes_nothing() {
    let disk = disk();
    let profile = &disk.profile;
    let (kept, private) = publication(profile);
    profile
        .keep_publication::<ProfileError>(&kept, &private)
        .unwrap();
    profile.database.delete(SIGNED_FLOOR_RECORD_NAME).unwrap();
    let stored = || {
        (
            profile.stored_publication_record().unwrap(),
            held_now(profile).sealed.to_vec(),
            profile
                .database
                .get(LEDGER_RECORD_NAME)
                .unwrap()
                .map(|ledger| ledger.to_vec()),
        )
    };
    let before = stored();
    let (again, other_private) = publication(profile);

    let outcome = profile.keep_publication::<ProfileError>(&again, &other_private);

    assert!(
        matches!(outcome, Err(ProfileError::RecordMissing)),
        "{outcome:?}"
    );
    assert_eq!(stored(), before);
    assert_eq!(profile.stored_signed_floor_record().unwrap(), None);
}

#[test]
fn a_stop_between_the_publication_record_and_the_keys_starts_again_and_keeps_the_counter() {
    let disk = disk();
    let (stopped, _private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&stopped).unwrap();
    let disk = disk
        .reopened_at(&ManualClock::at_unix_secs(1_790_000_000))
        .unwrap();
    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert_eq!(
        StoredFloor::read(&disk.profile).unwrap().floor,
        floor(1, 1),
        "the counter was written with the record"
    );

    let (again, private) = publication(&disk.profile);
    disk.profile
        .keep_publication::<ProfileError>(&again, &private)
        .unwrap();

    let PublicationState::Interrupted(held) = disk.profile.publication_state().unwrap() else {
        panic!("the second keep holds the record and the keys");
    };
    assert_eq!(*held, again);
    assert_eq!(StoredFloor::read(&disk.profile).unwrap().floor, floor(1, 1));
}

#[test]
fn a_damaged_record_fails_every_read_and_is_not_taken_for_an_absent_one() {
    let disk = disk();
    disk.profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, b"not a floor")
        .unwrap();

    for outcome in [
        StoredFloor::read(&disk.profile),
        StoredFloor::read_for_keep(&disk.profile, None),
    ] {
        assert!(matches!(
            outcome,
            Err(ProfileError::StoredRecordMalformed(
                StoredRecord::SignedFloor
            ))
        ));
    }
}

#[test]
fn keeping_a_publication_writes_the_floor_of_what_it_signed() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);

    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();

    let stored = StoredFloor::read(&disk.profile).unwrap();
    assert_eq!(stored.floor, floor(1, 1));
}

#[test]
fn keeping_a_publication_again_does_not_lower_a_floor_that_was_raised() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    let stored = StoredFloor::read_for_keep(&disk.profile, None).unwrap();
    disk.profile
        .database
        .transaction(|transaction| stored.raise_in(transaction, floor(9, 12)))
        .unwrap();

    // A stale record is replaced by a publication signed at version 1.
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    let after = StoredFloor::read(&disk.profile).unwrap();
    assert_eq!(after.floor, floor(9, 12));
}

#[test]
fn a_raise_whose_read_was_overtaken_fails_and_writes_nothing() {
    let disk = disk();
    let read = StoredFloor::read_for_keep(&disk.profile, None).unwrap();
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

/// The floor read is (2, 2): a raise to (3, 3) lifts it, a raise to (1, 1)
/// lifts nothing. Both still compare the bytes they read, so the record the
/// other writer put in between wins.
#[test]
fn a_raise_over_a_record_that_changed_after_the_read_fails_and_keeps_the_other_write() {
    let cases = [
        (
            "a_raise_over_a_record_that_changed_after_the_read_fails_and_keeps_the_other_write",
            floor(3, 3),
        ),
        (
            "a_raise_that_does_not_lift_the_floor_fails_when_the_record_changed_after_the_read",
            floor(1, 1),
        ),
    ];
    for (case, raised) in cases {
        let disk = disk();
        let first = StoredFloor::read_for_keep(&disk.profile, None).unwrap();
        disk.profile
            .database
            .transaction(|transaction| first.raise_in(transaction, floor(2, 2)))
            .unwrap();
        let read = StoredFloor::read(&disk.profile).unwrap();
        disk.profile
            .database
            .put(SIGNED_FLOOR_RECORD_NAME, &floor(5, 5).encode())
            .unwrap();

        let outcome = disk
            .profile
            .database
            .transaction(|transaction| read.raise_in(transaction, raised));

        assert!(
            matches!(
                outcome,
                Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
            ),
            "{case}"
        );
        let stored = disk
            .profile
            .database
            .get(SIGNED_FLOOR_RECORD_NAME)
            .unwrap()
            .unwrap();
        assert_eq!(SignedFloor::decode(&stored).unwrap(), floor(5, 5), "{case}");
    }
}
