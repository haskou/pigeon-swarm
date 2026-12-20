// SPDX-License-Identifier: AGPL-3.0-only
//! The claims of the one-time prekey ids of one batch (ADR 0014 section 2.6
//! rule 4), all made in one transaction: an id already used is not recorded
//! again and the caller draws another, and the batch is recorded whole or not
//! at all.
//!
//! Every key comes from the real chain and every file is a real `SQLCipher`
//! file. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use pigeon_store::database::Database;
use pigeon_store::error::{PrekeyError, StoreError};
use pigeon_store::prekey_ids::UsedPrekeyIds;

use crate::shared::Profile;

/// Claims `ids` in one transaction of `database` and returns, per id, whether
/// this call recorded it.
fn claim_in_one_transaction(
    used: &mut UsedPrekeyIds,
    database: &Database,
    ids: &[u32],
) -> Result<Vec<bool>, StoreError> {
    database.transaction(|transaction| {
        ids.iter()
            .map(|&id| used.claim(transaction, id))
            .collect::<Result<Vec<_>, StoreError>>()
    })
}

#[test]
fn every_id_claimed_in_one_transaction_is_used_and_still_used_after_a_restart() {
    let mut profile = Profile::new();
    let mut used = UsedPrekeyIds::load(&profile.database).unwrap();

    let claimed =
        claim_in_one_transaction(&mut used, &profile.database, &[1, 4_660, MAX_PREKEY_ID]).unwrap();

    assert_eq!(claimed, [true, true, true]);
    assert_eq!(used.len(), 3);
    profile.restart();
    let reloaded = UsedPrekeyIds::load(&profile.database).unwrap();
    assert_eq!(reloaded.len(), 3);
    for id in [1, 4_660, MAX_PREKEY_ID] {
        assert!(
            used.contains(id) && reloaded.contains(id),
            "id {id} was lost"
        );
    }
}

#[test]
fn a_used_id_in_the_middle_of_a_batch_is_not_claimed_again_and_the_redrawn_id_is() {
    let profile = Profile::new();
    let second = profile.second_handle();
    // Loaded while the profile was empty, as a live process would have.
    let mut used = UsedPrekeyIds::load(&profile.database).unwrap();
    let mut other = UsedPrekeyIds::load(&second).unwrap();
    claim_in_one_transaction(&mut other, &second, &[7]).unwrap();

    // 7 comes back `false`: the caller draws 10 in its place.
    let claimed = claim_in_one_transaction(&mut used, &profile.database, &[8, 7, 9, 10]).unwrap();

    assert_eq!(claimed, [true, false, true, true]);
    assert!(used.contains(7), "the set learns the id it lost");
    let stored = UsedPrekeyIds::load(&profile.database).unwrap();
    assert_eq!(stored.len(), 4, "7 is recorded once, by the other handle");
    assert!([7, 8, 9, 10].iter().all(|id| stored.contains(*id)));
}

#[test]
fn a_batch_whose_transaction_fails_records_none_of_its_ids() {
    let profile = Profile::new();
    let mut used = UsedPrekeyIds::load(&profile.database).unwrap();

    // 5 and 6 are claimed, then an id out of range fails the transaction.
    let error = claim_in_one_transaction(&mut used, &profile.database, &[5, 6, 0])
        .err()
        .unwrap();

    assert_eq!(error, StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
    assert!(UsedPrekeyIds::load(&profile.database).unwrap().is_empty());
    // A later batch claims them as new ids.
    let mut reloaded = UsedPrekeyIds::load(&profile.database).unwrap();
    let claimed = claim_in_one_transaction(&mut reloaded, &profile.database, &[5, 6]).unwrap();
    assert_eq!(claimed, [true, true]);
}

#[test]
fn an_id_claimed_twice_in_one_batch_is_recorded_once() {
    let profile = Profile::new();
    let mut used = UsedPrekeyIds::load(&profile.database).unwrap();

    let claimed = claim_in_one_transaction(&mut used, &profile.database, &[3, 3]).unwrap();

    assert_eq!(claimed, [true, false]);
    assert_eq!(UsedPrekeyIds::load(&profile.database).unwrap().len(), 1);
}

#[test]
fn a_claim_outside_the_range_records_nothing() {
    let profile = Profile::new();
    let mut used = UsedPrekeyIds::load(&profile.database).unwrap();
    for bad in [0, MAX_PREKEY_ID + 1, u32::MAX] {
        let error = claim_in_one_transaction(&mut used, &profile.database, &[bad])
            .err()
            .unwrap();
        assert_eq!(error, StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
    }
    assert!(used.is_empty());
    assert!(UsedPrekeyIds::load(&profile.database).unwrap().is_empty());
}
