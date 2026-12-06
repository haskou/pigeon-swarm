// SPDX-License-Identifier: AGPL-3.0-only
//! The unconfirmed mark of the records: written with the first write, cleared with the same bytes, never set on stored records.

use super::support::{Profile, RECORD_NAME, assert_holds, records};
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_records::{Observed, OwnRecords, load, replace};

fn unconfirmed(doc: (u64, &[u8]), list: (u64, &[u8])) -> OwnRecords {
    records(doc, list).with_unconfirmed_listing()
}

#[test]
fn records_written_without_a_mark_load_as_confirmed() {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc"), (1, b"list")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    // Byte for byte what every record written before the mark holds.
    let stored = profile.database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(stored[0], 1);
}

#[test]
fn the_mark_is_stored_with_the_first_write_and_survives_a_restart() {
    let mut profile = Profile::new();
    replace(
        &profile.database,
        None,
        &unconfirmed((1, b"doc"), (2, b"list v2")),
        Observed::NoBaseline,
    )
    .unwrap();

    profile.restart();

    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2"));
    assert_eq!(profile.database.get(RECORD_NAME).unwrap().unwrap()[0], 2);
}

#[test]
fn the_mark_is_cleared_with_the_same_bytes() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&marked),
        &marked.clone().with_confirmed_listing(),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2"));
}

#[test]
fn the_mark_is_not_cleared_by_a_write_that_also_changes_the_records() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    let result = replace(
        &profile.database,
        Some(&marked),
        &records((1, b"doc"), (3, b"list v3")),
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}

#[test]
fn a_newer_write_keeps_the_mark_when_it_carries_it() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&marked),
        &unconfirmed((1, b"doc"), (3, b"list v3")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (3, b"list v3"));
}

#[test]
fn the_mark_is_never_set_on_records_that_were_stored_without_it() {
    let profile = Profile::new();
    let plain = records((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &plain, Observed::NoBaseline).unwrap();

    for marked in [
        plain.clone().with_unconfirmed_listing(),
        unconfirmed((1, b"doc"), (3, b"list v3")),
    ] {
        assert_eq!(
            replace(
                &profile.database,
                Some(&plain),
                &marked,
                Observed::NoBaseline
            )
            .err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}

#[test]
fn a_swap_that_expects_the_other_mark_state_is_lost() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();
    let plain = marked.clone().with_confirmed_listing();

    // The writer believes the listing is confirmed already.
    let result = replace(
        &profile.database,
        Some(&plain),
        &plain,
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}
