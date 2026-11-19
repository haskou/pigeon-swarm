// SPDX-License-Identifier: AGPL-3.0-only
//! A list is written only when its observation is committed in the same transaction.

use super::support::{Owner, RAISED_AT, set_of};
use crate::own_records::support::Profile;
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_device_notices::{commit, commit_in};

/// The own records of a profile, for the writes below.
fn own_records_of(list_version: u64, list: &[u8]) -> pigeon_store::own_records::OwnRecords {
    pigeon_store::own_records::OwnRecords::new(
        pigeon_store::contacts::SignedRecord::new(1, b"identity doc".to_vec()).unwrap(),
        pigeon_store::contacts::SignedRecord::new(list_version, list.to_vec()).unwrap(),
    )
}

#[test]
fn a_list_is_written_only_when_its_observation_is_committed_in_the_same_transaction() {
    use pigeon_store::own_records::{Observed, replace_in};
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    let records = own_records_of(1, b"list v1");

    // Before the commit the store shows no observation of this transition.
    let early = profile
        .database
        .transaction(|writes| replace_in(writes, None, &records, Observed::List(&baseline)));
    assert_eq!(
        early,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );

    // Committed in the same transaction, the write goes through.
    let together = profile.database.transaction(|writes| {
        commit_in(writes, &baseline, RAISED_AT)?;
        replace_in(writes, None, &records, Observed::List(&baseline))
    });
    assert_eq!(together, Ok(()));
    assert!(
        pigeon_store::own_records::load(&profile.database)
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_committed_transition_of_another_list_version_does_not_prove_the_write() {
    use pigeon_store::own_records::{Observed, replace_in};
    let profile = Profile::new();
    let owner = Owner::new();
    // The baseline observed list v1; the write stores a list v2.
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));

    let result = profile.database.transaction(|writes| {
        commit_in(writes, &baseline, RAISED_AT)?;
        replace_in(
            writes,
            None,
            &own_records_of(2, b"list v2"),
            Observed::List(&baseline),
        )
    });

    assert_eq!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
    assert!(
        pigeon_store::own_records::load(&profile.database)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_write_for_a_profile_with_no_baseline_is_refused_once_an_anchor_is_stored() {
    use pigeon_store::own_records::{Observed, replace};
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).unwrap();

    let result = replace(
        &profile.database,
        None,
        &own_records_of(1, b"list v1"),
        Observed::NoBaseline,
    );

    assert_eq!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
}

#[test]
fn a_mark_only_write_cannot_change_the_list() {
    use pigeon_store::own_records::{Observed, replace};
    let profile = Profile::new();
    let first = own_records_of(1, b"list v1");
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    let same = replace(&profile.database, Some(&first), &first, Observed::SameList);
    let changed = replace(
        &profile.database,
        Some(&first),
        &own_records_of(2, b"list v2"),
        Observed::SameList,
    );

    assert_eq!(same, Ok(()));
    assert_eq!(
        changed,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
}
