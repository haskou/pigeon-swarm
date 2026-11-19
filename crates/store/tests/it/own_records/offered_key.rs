// SPDX-License-Identifier: AGPL-3.0-only
//! The records and the offered key are stored by one transaction, and a lost swap stores neither.

use super::support::{Profile, assert_holds, records};
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::offered_keys;
use pigeon_store::offered_keys::OfferedKeys;
use pigeon_store::own_records::{Observed, replace, replace_in};

fn device_key() -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

#[test]
fn the_records_and_the_offered_key_are_stored_by_one_transaction() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();
    let offered = OfferedKeys::new().with(device_key()).unwrap();

    profile
        .database
        .transaction(|writes| {
            replace_in(
                writes,
                Some(&first),
                &records((1, b"doc"), (2, b"list v2")),
                Observed::NoBaseline,
            )?;
            offered_keys::replace_in(writes, None, &offered)
        })
        .unwrap();

    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2"));
    assert_eq!(
        offered_keys::load(&profile.database).unwrap(),
        Some(offered)
    );
}

#[test]
fn a_lost_swap_of_the_records_stores_no_offered_key() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();
    let other = profile.second_handle();
    replace(
        &other,
        Some(&first),
        &records((1, b"doc"), (2, b"list v2 a")),
        Observed::NoBaseline,
    )
    .unwrap();

    let result = profile.database.transaction(|writes| {
        offered_keys::replace_in(
            writes,
            None,
            &OfferedKeys::new().with(device_key()).unwrap(),
        )?;
        replace_in(
            writes,
            Some(&first),
            &records((1, b"doc"), (2, b"list v2 b")),
            Observed::NoBaseline,
        )
    });

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2 a"));
    assert!(offered_keys::load(&profile.database).unwrap().is_none());
}

#[test]
fn a_lost_swap_of_the_offered_keys_stores_no_records() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();
    let held_set = OfferedKeys::new().with(device_key()).unwrap();
    offered_keys::replace(&profile.database, None, &held_set).unwrap();

    // The writer believes the record is absent.
    let result = profile.database.transaction(|writes| {
        replace_in(
            writes,
            Some(&first),
            &records((1, b"doc"), (2, b"list v2")),
            Observed::NoBaseline,
        )?;
        offered_keys::replace_in(
            writes,
            None,
            &OfferedKeys::new().with(device_key()).unwrap(),
        )
    });

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (1, b"list v1"));
    assert_eq!(
        offered_keys::load(&profile.database).unwrap(),
        Some(held_set)
    );
}

// The unconfirmed mark of a recovery that may have reached a node (PS-733).
