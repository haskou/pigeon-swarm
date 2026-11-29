// SPDX-License-Identifier: AGPL-3.0-only
//! The two records of the activation (ADR 0025 sections 2.8.5 and 2.8.6): the
//! layouts, the strict readers and the report of the grants the provisioning
//! left out, whose count stays open because this version sends no overflow
//! batch. A real profile (`SQLCipher`, production Argon2id).

use super::{
    ActivationRecords, FORMAT, GrantsPending, LISTED_LEN, LISTED_RECORD, ListedVersion,
    OVERFLOW_LEN, OVERFLOW_RECORD, OverflowCount,
};
use crate::profile::{Profile, ProfileError, StoredRecord};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"activation records test password";
const INITIATOR: [u8; 32] = [0x3C; 32];

struct Disk {
    _directory: tempfile::TempDir,
    profile: Profile,
}

fn disk() -> Disk {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
    Disk {
        _directory: directory,
        profile,
    }
}

fn overflow_record(expected: u32, received: u32) -> Vec<u8> {
    let mut record = vec![FORMAT];
    record.extend_from_slice(&INITIATOR);
    record.extend_from_slice(&expected.to_be_bytes());
    record.extend_from_slice(&received.to_be_bytes());
    record
}

#[test]
fn the_overflow_record_is_forty_one_bytes_in_the_layout_of_the_adr() {
    let count = OverflowCount::announced(INITIATOR, 0x0102_0304);

    let record = count.encode();

    assert_eq!(record.len(), 41);
    assert_eq!(record.len(), OVERFLOW_LEN);
    assert_eq!(record[0], 1, "format");
    assert_eq!(record[1..33], INITIATOR, "initiator");
    assert_eq!(record[33..37], [1, 2, 3, 4], "expected, big endian");
    assert_eq!(record[37..41], [0, 0, 0, 0], "received starts at zero");
    assert_eq!(OverflowCount::decode(&record), Some(count));
}

#[test]
fn the_listed_record_is_nine_bytes_in_the_layout_of_the_adr() {
    let record = ListedVersion(0x0102_0304_0506_0708).encode();

    assert_eq!(record.len(), 9);
    assert_eq!(record.len(), LISTED_LEN);
    assert_eq!(
        record,
        [1, 1, 2, 3, 4, 5, 6, 7, 8],
        "format, then BE version"
    );
    assert_eq!(
        ListedVersion::decode(&record),
        Some(ListedVersion(0x0102_0304_0506_0708))
    );
}

#[test]
fn the_listed_record_of_version_one_is_read_and_version_zero_is_refused() {
    assert_eq!(
        ListedVersion::decode(&[FORMAT, 0, 0, 0, 0, 0, 0, 0, 1]),
        Some(ListedVersion(1))
    );
    assert_eq!(
        ListedVersion::decode(&[FORMAT, 0, 0, 0, 0, 0, 0, 0, 0]),
        None
    );
}

#[test]
fn a_listed_record_of_another_length_or_format_is_not_decoded() {
    assert_eq!(ListedVersion::decode(&[]), None);
    assert_eq!(ListedVersion::decode(&[FORMAT, 0, 0, 0, 0, 0, 0, 1]), None);
    assert_eq!(
        ListedVersion::decode(&[FORMAT, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        None
    );
    assert_eq!(ListedVersion::decode(&[2, 0, 0, 0, 0, 0, 0, 0, 1]), None);
}

#[test]
fn the_activation_writes_the_listed_record_of_its_version() {
    let disk = disk();
    let records = ActivationRecords::of(0x0102, INITIATOR, 0, 0);

    disk.profile
        .database
        .transaction(|transaction| records.write(transaction))
        .unwrap();

    assert_eq!(
        disk.profile.stored_record(LISTED_RECORD),
        Some(vec![FORMAT, 0, 0, 0, 0, 0, 0, 1, 2])
    );
}

#[test]
fn more_announced_than_carried_makes_an_overflow_of_the_difference() {
    let records = ActivationRecords::of(4, INITIATOR, 700, 64);

    assert_eq!(
        records.overflow,
        Some(OverflowCount::announced(INITIATOR, 636))
    );
    assert_eq!(records.listed_version, 4);
}

#[test]
fn as_many_carried_as_announced_makes_no_overflow() {
    assert_eq!(ActivationRecords::of(4, INITIATOR, 64, 64).overflow, None);
    assert_eq!(ActivationRecords::of(4, INITIATOR, 0, 0).overflow, None);
}

#[test]
fn fewer_announced_than_carried_makes_no_overflow() {
    // A payload that says so is refused when it is parsed; the arithmetic must
    // still not wrap into a huge count.
    assert_eq!(ActivationRecords::of(4, INITIATOR, 1, 2).overflow, None);
}

#[test]
fn an_overflow_of_the_whole_u32_range_is_kept_whole() {
    let records = ActivationRecords::of(4, INITIATOR, u32::MAX, 0);

    assert_eq!(
        records.overflow,
        Some(OverflowCount::announced(INITIATOR, u32::MAX))
    );
}

#[test]
fn a_profile_with_no_overflow_record_has_no_grants_pending() {
    let disk = disk();

    assert_eq!(
        disk.profile.grants_pending().unwrap(),
        GrantsPending::Complete
    );
}

#[test]
fn an_overflow_record_is_reported_as_grants_arriving_with_its_counts() {
    let disk = disk();
    disk.profile
        .plant_record(OVERFLOW_RECORD, &overflow_record(636, 0));

    assert_eq!(
        disk.profile.grants_pending().unwrap(),
        GrantsPending::Arriving {
            received: 0,
            expected: 636
        }
    );

    disk.profile
        .plant_record(OVERFLOW_RECORD, &overflow_record(636, 635));

    assert_eq!(
        disk.profile.grants_pending().unwrap(),
        GrantsPending::Arriving {
            received: 635,
            expected: 636
        }
    );
}

#[test]
fn a_malformed_overflow_record_reads_as_incomplete_and_never_as_complete() {
    let disk = disk();
    let valid = overflow_record(10, 3);
    let mut another_format = valid.clone();
    another_format[0] = 2;
    let mut one_longer = valid.clone();
    one_longer.push(0);
    let cases: [(&str, Vec<u8>); 8] = [
        ("empty", Vec::new()),
        ("one byte short", valid[..valid.len() - 1].to_vec()),
        ("one byte long", one_longer),
        ("another format byte", another_format),
        ("expected zero", overflow_record(0, 0)),
        ("received equal to expected", overflow_record(10, 10)),
        ("received above expected", overflow_record(10, 11)),
        ("garbage", vec![0xAB; 41]),
    ];

    for (shape, record) in cases {
        disk.profile.plant_record(OVERFLOW_RECORD, &record);
        assert_eq!(
            disk.profile.grants_pending().unwrap(),
            GrantsPending::Incomplete,
            "{shape}"
        );
    }
}

#[test]
fn the_listing_version_of_the_activation_reads_back() {
    let disk = disk();
    assert_eq!(disk.profile.listing_seen_at_activation().unwrap(), None);

    disk.profile
        .plant_listing_seen_at_activation(0x0102_0304_0506_0708);

    assert_eq!(
        disk.profile.listing_seen_at_activation().unwrap(),
        Some(0x0102_0304_0506_0708)
    );
}

#[test]
fn a_listing_version_record_that_is_not_exactly_the_layout_is_refused() {
    let disk = disk();
    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("format only", vec![FORMAT]),
        ("one byte short", vec![FORMAT, 0, 0, 0, 0, 0, 0, 1]),
        ("one byte long", vec![FORMAT, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        ("another format byte", vec![2, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("version zero", vec![FORMAT, 0, 0, 0, 0, 0, 0, 0, 0]),
    ];

    for (shape, record) in cases {
        disk.profile.plant_record(LISTED_RECORD, &record);
        assert!(
            matches!(
                disk.profile.listing_seen_at_activation(),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::ListingVersion
                ))
            ),
            "{shape}"
        );
    }
}
