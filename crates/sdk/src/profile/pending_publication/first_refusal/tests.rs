// SPDX-License-Identifier: AGPL-3.0-only
//! The time of the first refusal of a kept publication at another node (exit
//! O1): the 24 hours, the record stored once, and a strict reader that never
//! takes a damaged record for "no record". A real profile.

use super::{
    FIRST_REFUSAL_RECORD_NAME, FirstRefusal, MOVE_AFTER_SECONDS, read, record_first_refusal,
};
use crate::profile::{
    ProfileError, StoredRecord,
    pending_publication::{
        RECORD_NAME,
        tests::{disk, publication},
    },
};

/// A Unix time of a first refusal in these tests (2026).
const REFUSED_AT: u64 = 1_790_000_000;

#[test]
fn the_wait_is_24_hours() {
    assert_eq!(MOVE_AFTER_SECONDS, 86_400);
}

#[test]
fn a_move_is_refused_one_second_before_the_24_hours_and_allowed_at_them() {
    let refusal = FirstRefusal { at: REFUSED_AT };

    assert!(!refusal.allows_move_at(REFUSED_AT + 86_399));
    assert!(refusal.allows_move_at(REFUSED_AT + 86_400));
    assert!(refusal.allows_move_at(REFUSED_AT + 86_401));
    assert_eq!(refusal.may_move_after(), REFUSED_AT + 86_400);
}

#[test]
fn a_clock_before_the_first_refusal_moves_nothing() {
    let refusal = FirstRefusal { at: REFUSED_AT };

    assert!(!refusal.allows_move_at(REFUSED_AT - 1));
    assert!(!refusal.allows_move_at(0));
}

#[test]
fn a_first_refusal_whose_24_hours_do_not_fit_never_moves() {
    let refusal = FirstRefusal {
        at: u64::MAX - 86_399,
    };

    assert!(!refusal.allows_move_at(u64::MAX));
    assert_eq!(refusal.may_move_after(), u64::MAX);
}

#[test]
fn the_record_is_the_format_byte_and_the_time() {
    let disk = disk();

    record_first_refusal(&disk.profile, REFUSED_AT).unwrap();

    let stored = disk
        .profile
        .database
        .get(FIRST_REFUSAL_RECORD_NAME)
        .unwrap()
        .unwrap();
    assert_eq!(
        *stored,
        [&[1][..], &REFUSED_AT.to_be_bytes()].concat(),
        "format 1, then u64 BE Unix seconds: 9 bytes"
    );
}

#[test]
fn a_later_refusal_keeps_the_first_one() {
    let disk = disk();
    record_first_refusal(&disk.profile, REFUSED_AT).unwrap();

    let in_force = record_first_refusal(&disk.profile, REFUSED_AT + 3_600).unwrap();

    assert_eq!(in_force.at, REFUSED_AT);
    assert_eq!(read(&disk.profile).unwrap(), Some(in_force));
}

#[test]
fn a_damaged_record_is_refused_and_never_read_as_no_record() {
    let valid = [&[1][..], &REFUSED_AT.to_be_bytes()].concat();
    let mut wrong_format = valid.clone();
    wrong_format[0] = 2;
    let mut one_more_byte = valid.clone();
    one_more_byte.push(0);
    let one_byte_short = valid[..8].to_vec();
    let time_zero = [&[1][..], &0_u64.to_be_bytes()].concat();

    for (case, record) in [
        ("wrong format", wrong_format),
        ("one byte more", one_more_byte),
        ("one byte short", one_byte_short),
        ("time 0", time_zero),
        ("empty", Vec::new()),
    ] {
        let disk = disk();
        disk.profile
            .database
            .put(FIRST_REFUSAL_RECORD_NAME, &record)
            .unwrap();

        assert!(
            matches!(
                read(&disk.profile),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::FirstRefusal
                ))
            ),
            "{case}"
        );
        assert!(
            matches!(
                record_first_refusal(&disk.profile, REFUSED_AT),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::FirstRefusal
                ))
            ),
            "{case}: a refusal does not write over it"
        );
        assert_eq!(
            *disk
                .profile
                .database
                .get(FIRST_REFUSAL_RECORD_NAME)
                .unwrap()
                .unwrap(),
            record,
            "{case}: the damaged record stays"
        );
    }
}

#[test]
fn a_new_record_of_a_publication_ends_the_first_refusal_of_the_old_one() {
    let disk = disk();
    record_first_refusal(&disk.profile, REFUSED_AT).unwrap();
    let (pending, private) = publication(&disk.profile);

    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();

    assert!(disk.profile.database.get(RECORD_NAME).unwrap().is_some());
    assert_eq!(read(&disk.profile).unwrap(), None);
}

#[test]
fn the_finish_ends_the_first_refusal() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    record_first_refusal(&disk.profile, REFUSED_AT).unwrap();

    disk.profile.finish_publication(REFUSED_AT + 10).unwrap();

    assert_eq!(read(&disk.profile).unwrap(), None);
    assert!(disk.profile.database.get(RECORD_NAME).unwrap().is_none());
}
