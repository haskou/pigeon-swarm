// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of every session row of an account: which names it reaches and how many it counts.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::mothers::{self, Account, device_auth_public_key};

use super::*;
use crate::test_fixture::{new_database, real_keys, remote_device};

/// The row name of device `id` holding `key` in the account of `provisioning`.
fn row_of(provisioning: &[u8; 64], id: u8, key: DeviceAuthPublicKey) -> String {
    row_name(&SessionRecordAddress::of(&remote_device(provisioning, id, key)).expect("address"))
}

fn plant(database: &Database, names: &[String]) {
    for name in names {
        RawRecords::put(database, name, b"record").expect("planted");
    }
}

fn delete_account(database: &Database, provisioning: &[u8; 64]) -> usize {
    let account = *Account::of(provisioning).keys().account_id();
    database
        .transaction(|transaction| delete_account_rows_in(transaction, &account))
        .expect("deleted")
}

#[test]
fn the_delete_of_an_account_reaches_the_rows_of_every_key_and_id_of_it_and_no_other_account() {
    let (_, database_key, _) = real_keys("sessions unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = new_database(&directory, &database_key);
    let (key, other_key) = (device_auth_public_key(), device_auth_public_key());
    let a = mothers::provisioning_a();
    let ours: Vec<String> = [(1, key), (2, key), (12, key), (1, other_key)]
        .into_iter()
        .map(|(id, key)| row_of(a, id, key))
        .collect();
    let others: Vec<String> = [1, 12]
        .into_iter()
        .map(|id| row_of(mothers::provisioning_b(), id, key))
        .collect();
    plant(&database, &ours);
    plant(&database, &others);

    let removed = delete_account(&database, a);

    assert_eq!(removed, ours.len());
    for name in &ours {
        assert!(database.get(name).expect("read").is_none(), "{name}");
    }
    for name in &others {
        assert!(database.get(name).expect("read").is_some(), "{name}");
    }
    assert_eq!(
        delete_account(&database, a),
        0,
        "a second delete finds none"
    );
}
