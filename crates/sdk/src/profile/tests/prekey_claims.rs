// SPDX-License-Identifier: AGPL-3.0-only
//! The claims on prekey ids that two open handles of one profile make, each
//! batch in one store transaction.

use pigeon_core::{error::CoreError, registration::PublicationRoom};
use pigeon_crypto::error::DirectoryError;

use super::*;
use crate::{error::SdkError, profile::pending_publication::draw_claimed};

fn new_profile(directory: &tempfile::TempDir) -> Profile {
    Profile::open_or_create(&database_path(directory), PASSWORD.as_bytes(), SEED).unwrap()
}

#[test]
fn a_used_id_in_the_middle_of_a_batch_writes_nothing_and_the_redrawn_ids_are_fresh() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let other =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED))
            .unwrap();
    let claims = profile.prekey_id_claims().unwrap();
    // Another process takes 21 after this batch loaded its used set.
    other
        .prekey_id_claims()
        .unwrap()
        .claimed(|is_used| {
            assert!(!is_used(21));
            Ok(())
        })
        .unwrap();

    claims
        .claimed(|is_used| {
            assert!(!is_used(20));
            assert!(is_used(21), "an id another process recorded is drawn again");
            assert!(!is_used(22), "the id drawn in its place is claimed");
            Ok(())
        })
        .unwrap();

    let used = profile.used_prekey_ids().unwrap();
    assert_eq!(used.len(), 3, "21 is recorded once, by the other process");
    assert!([20, 21, 22].iter().all(|id| used.contains(*id)));
    // Two full draws claim 200 ids that are all new: none is reused.
    for _ in 0..2 {
        draw_claimed(&profile, PublicationRoom::check(0, 100).unwrap(), &[]).unwrap();
    }
    assert_eq!(profile.used_prekey_ids().unwrap().len(), 203);
}

#[test]
fn an_id_is_not_handed_out_twice_by_the_same_claims() {
    let directory = tempfile::tempdir().unwrap();
    let profile = new_profile(&directory);

    profile
        .prekey_id_claims()
        .unwrap()
        .claimed(|is_used| {
            assert!(!is_used(9));
            assert!(is_used(9));
            Ok(())
        })
        .unwrap();

    assert_eq!(profile.used_prekey_ids().unwrap().len(), 1);
}

#[test]
fn a_store_failure_while_claiming_is_returned_stops_the_claims_and_records_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let profile = new_profile(&directory);

    let error = profile
        .prekey_id_claims()
        .unwrap()
        .claimed(|is_used| {
            assert!(!is_used(5));
            // Id 0 is out of range: the store refuses it, the predicate must
            // not pass it as a free id, nor any id after it.
            assert!(is_used(0));
            assert!(is_used(MAX_PREKEY_ID));
            Ok(())
        })
        .err()
        .unwrap();

    assert_eq!(
        error,
        SdkError::from(StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange))
    );
    assert!(profile.used_prekey_ids().unwrap().is_empty());
}

#[test]
fn a_draw_that_fails_records_none_of_its_ids() {
    let directory = tempfile::tempdir().unwrap();
    let profile = new_profile(&directory);
    let exhausted = || CoreError::Directory(DirectoryError::PrekeyIdsExhausted);

    let error = profile
        .prekey_id_claims()
        .unwrap()
        .claimed(|is_used| -> Result<(), CoreError> {
            assert!(!is_used(11) && !is_used(12));
            Err(exhausted())
        })
        .err()
        .unwrap();

    assert_eq!(error, SdkError::from(exhausted()));
    assert!(profile.used_prekey_ids().unwrap().is_empty());
}
