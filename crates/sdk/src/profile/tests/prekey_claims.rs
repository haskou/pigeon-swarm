// SPDX-License-Identifier: AGPL-3.0-only
//! The claims on prekey ids that two open handles of one profile make.

use super::*;

#[test]
fn of_two_open_handles_only_the_first_to_claim_an_id_keeps_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let second =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED))
            .unwrap();
    // Both read the used set while it was empty, like two live processes.
    let first_claims = first.prekey_id_claims().unwrap();
    let second_claims = second.prekey_id_claims().unwrap();

    assert!(!first_claims.is_used(4_242));
    assert!(
        second_claims.is_used(4_242),
        "the second handle took an id the first owns"
    );
    assert!(!second_claims.is_used(4_243));
    first_claims.finish().unwrap();
    second_claims.finish().unwrap();

    let used = first.used_prekey_ids().unwrap();
    assert_eq!(used.len(), 2);
    assert!(used.contains(4_242) && used.contains(4_243));
}

#[test]
fn an_id_is_not_handed_out_twice_by_the_same_claims() {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let claims = profile.prekey_id_claims().unwrap();

    assert!(!claims.is_used(9));
    assert!(claims.is_used(9));
    claims.finish().unwrap();
}

#[test]
fn a_store_failure_while_claiming_is_reported_by_finish_and_stops_the_claims() {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let claims = profile.prekey_id_claims().unwrap();

    // Id 0 is out of range: the store refuses it, the predicate must not
    // pass it as a free id.
    assert!(claims.is_used(0));
    assert!(claims.is_used(MAX_PREKEY_ID));
    let error = claims.finish().err().unwrap();

    assert_eq!(error, StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
    assert!(profile.used_prekey_ids().unwrap().is_empty());
}
