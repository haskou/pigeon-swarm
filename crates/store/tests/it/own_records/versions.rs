// SPDX-License-Identifier: AGPL-3.0-only
//! The published bytes: load after a restart, replacement by a higher version, stale reads and malformed values.

use super::support::{Profile, RECORD_NAME, assert_holds, encoded, records};
use pigeon_store::contacts::MAX_SIGNED_RECORD_BYTES;
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_records::{Observed, load, replace};

#[test]
fn a_profile_that_published_nothing_loads_none() {
    let profile = Profile::new();
    assert!(load(&profile.database).unwrap().is_none());
}

#[test]
fn the_published_bytes_load_back_exactly_after_a_restart() {
    let mut profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc v1"), (3, b"list v3")),
        Observed::NoBaseline,
    )
    .unwrap();

    profile.restart();

    assert_holds(&profile.database, (1, b"doc v1"), (3, b"list v3"));
}

#[test]
fn other_bytes_at_the_stored_version_are_refused_and_the_first_stay() {
    let profile = Profile::new();
    let first = records((1, b"doc signed once"), (1, b"list signed once"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    // The same version signed a second time has other bytes.
    let resigned_doc = records((1, b"doc signed twice"), (1, b"list signed once"));
    let resigned_list = records((1, b"doc signed once"), (1, b"list signed twice"));

    for fork in [&resigned_doc, &resigned_list] {
        assert_eq!(
            replace(&profile.database, Some(&first), fork, Observed::NoBaseline).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert_holds(
        &profile.database,
        (1, b"doc signed once"),
        (1, b"list signed once"),
    );
}

#[test]
fn the_same_bytes_again_are_accepted() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&first),
        &first,
        Observed::NoBaseline,
    )
    .unwrap();

    assert_holds(&profile.database, (1, b"doc"), (1, b"list"));
}

#[test]
fn a_higher_version_replaces_one_record_and_keeps_the_other() {
    let profile = Profile::new();
    let first = records((1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&first),
        &records((1, b"doc v1"), (2, b"list v2")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert_holds(&profile.database, (1, b"doc v1"), (2, b"list v2"));
}

#[test]
fn a_lower_version_is_refused() {
    let profile = Profile::new();
    let held = records((2, b"doc v2"), (2, b"list v2"));
    replace(&profile.database, None, &held, Observed::NoBaseline).unwrap();

    for older in [
        records((1, b"doc v1"), (2, b"list v2")),
        records((2, b"doc v2"), (1, b"list v1")),
    ] {
        assert_eq!(
            replace(&profile.database, Some(&held), &older, Observed::NoBaseline).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert_holds(&profile.database, (2, b"doc v2"), (2, b"list v2"));
}

#[test]
fn records_cannot_be_written_as_the_first_when_some_are_stored() {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc"), (1, b"list")),
        Observed::NoBaseline,
    )
    .unwrap();

    let result = replace(
        &profile.database,
        None,
        &records((1, b"other doc"), (1, b"other list")),
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (1, b"list"));
}

#[test]
fn of_two_handles_that_read_version_one_only_one_writes_version_two() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();
    let other = profile.second_handle();

    replace(
        &profile.database,
        Some(&first),
        &records((1, b"doc"), (2, b"list v2 a")),
        Observed::NoBaseline,
    )
    .unwrap();
    let late = replace(
        &other,
        Some(&first),
        &records((1, b"doc"), (2, b"list v2 b")),
        Observed::NoBaseline,
    );

    assert_eq!(
        late.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2 a"));
}

#[test]
fn the_stored_record_is_the_format_both_versions_both_lengths_and_both_bodies() {
    let mut expected = vec![1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2];
    expected.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 7]);
    expected.extend_from_slice(b"doc");
    expected.extend_from_slice(b"list v2");

    assert_eq!(encoded((1, b"doc"), (2, b"list v2")), expected);
}

#[test]
fn an_edited_stored_value_is_malformed_and_is_not_rewritten() {
    let good = encoded((1, b"doc"), (1, b"list"));
    // Format bytes 1 and 2 are the two states of the listing mark; every other
    // value is corruption.
    let mut wrong_format = good.clone();
    wrong_format[0] = 3;
    let mut zero_format = good.clone();
    zero_format[0] = 0;
    let mut trailing = good.clone();
    trailing.push(0);
    let truncated = good[..good.len() - 1].to_vec();
    let mut empty_doc = good.clone();
    empty_doc[17..21].copy_from_slice(&0_u32.to_be_bytes());
    let mut over_cap = good.clone();
    let too_long = u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).unwrap();
    over_cap[17..21].copy_from_slice(&too_long.to_be_bytes());

    for (name, edited) in [
        ("format", wrong_format),
        ("zero format", zero_format),
        ("trailing", trailing),
        ("truncated", truncated),
        ("empty doc", empty_doc),
        ("over cap", over_cap),
        ("nothing", Vec::new()),
    ] {
        let profile = Profile::new();
        profile.database.put(RECORD_NAME, &edited).unwrap();

        assert_eq!(
            load(&profile.database).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)),
            "{name}"
        );
        // A malformed stored value is not a value to compare against either.
        let over = replace(
            &profile.database,
            None,
            &records((1, b"doc"), (1, b"list")),
            Observed::NoBaseline,
        );
        assert_eq!(
            over.err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged)),
            "{name}"
        );
        assert_eq!(
            profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec(),
            edited,
            "{name}"
        );
    }
}

#[test]
fn the_largest_signed_records_are_kept_and_read_back() {
    let profile = Profile::new();
    let big = vec![7_u8; MAX_SIGNED_RECORD_BYTES];
    replace(
        &profile.database,
        None,
        &records((1, &big), (1, &big)),
        Observed::NoBaseline,
    )
    .unwrap();

    let held = load(&profile.database).unwrap().unwrap();
    assert_eq!(held.identity_doc().bytes(), big.as_slice());
    assert_eq!(held.device_list().bytes(), big.as_slice());
}

// The keep of a list and the record of the key it offers are one step.
