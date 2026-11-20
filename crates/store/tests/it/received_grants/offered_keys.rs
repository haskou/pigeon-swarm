// SPDX-License-Identifier: AGPL-3.0-only
//! The record of the offered keys (PS-710) shares the transaction of the grants.

use super::support::{fresh_mailbox_id, sender};
use crate::mailbox_common::{network, new_database, real_keys, received_grant, reopen};
use pigeon_store::error::{MailboxError, OwnRecordError, StoreError};
use pigeon_store::offered_keys;
use pigeon_store::offered_keys::OfferedKeys;
use pigeon_store::received_grants::{GrantOutcome, held_version, load, store, store_in};

const OFFERED_RECORD: &str = "own.offered_keys.v1";

fn device_key() -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

#[test]
fn the_offered_keys_follow_the_documented_layout_and_load_back_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    assert!(offered_keys::load(&database).unwrap().is_none());
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();

    offered_keys::replace(&database, None, &set).unwrap();

    let stored = database.get(OFFERED_RECORD).unwrap().unwrap();
    assert_eq!(stored.len(), 1 + 2 + 33);
    assert_eq!(&stored[..3], &[1, 0, 1], "format 1, count 1 big endian");
    assert_eq!(&stored[3..], key.serialize().as_slice());
    drop(database);
    let reopened = reopen(&path, &root_key, &wrapped);
    assert_eq!(offered_keys::load(&reopened).unwrap(), Some(set));
}

#[test]
fn the_offered_keys_are_replaced_only_while_the_stored_value_is_the_expected_one() {
    let (_, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let first = OfferedKeys::new().with(device_key()).unwrap();
    let second = first.with(device_key()).unwrap();
    offered_keys::replace(&database, None, &first).unwrap();

    for expected in [None, Some(&second)] {
        let lost = offered_keys::replace(&database, expected, &second);
        assert!(matches!(
            lost,
            Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
        ));
    }

    assert_eq!(offered_keys::load(&database).unwrap(), Some(first.clone()));
    offered_keys::replace(&database, Some(&first), &second).unwrap();
    assert_eq!(offered_keys::load(&database).unwrap(), Some(second));
}

#[test]
fn an_edited_record_of_offered_keys_is_malformed_and_is_not_rewritten() {
    let (_, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = OfferedKeys::new().with(device_key()).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let mut edited = database.get(OFFERED_RECORD).unwrap().unwrap().to_vec();
    edited[3] ^= 0xFF;
    database.put(OFFERED_RECORD, &edited).unwrap();

    assert!(matches!(
        offered_keys::load(&database),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    ));
    let swap = offered_keys::replace(&database, Some(&set), &OfferedKeys::new());
    assert!(matches!(
        swap,
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    ));
    assert_eq!(
        database.get(OFFERED_RECORD).unwrap().unwrap().to_vec(),
        edited
    );
}

#[test]
fn a_grant_and_the_removal_of_the_offered_key_commit_together() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let new_grant = received_grant(&public, fresh_mailbox_id(&root_key), 1);

    database
        .transaction(|writes| {
            store_in(writes, &root_key, &from, &new_grant)?;
            offered_keys::replace_in(writes, Some(&set), &set.without(&key))
        })
        .unwrap();

    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_some()
    );
    assert!(offered_keys::load(&database).unwrap().unwrap().is_empty());
}

#[test]
fn store_in_reads_through_the_transaction_and_sees_its_earlier_writes() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let first = received_grant(&public, mailbox_id, 1);
    let second = received_grant(&public, mailbox_id, 2);

    // The second grant replaces the first only if the read sees the first write,
    // which the transaction has not committed yet.
    let outcomes = database
        .transaction::<_, StoreError>(|writes| {
            Ok((
                store_in(writes, &root_key, &from, &first)?,
                store_in(writes, &root_key, &from, &second)?,
            ))
        })
        .unwrap();

    assert_eq!(
        (outcomes.0, outcomes.1),
        (GrantOutcome::Stored, GrantOutcome::Replaced)
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), Some(2));
}

#[test]
fn a_lost_swap_of_the_offered_keys_rolls_the_grant_back() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let new_grant = received_grant(&public, fresh_mailbox_id(&root_key), 1);
    let not_stored = OfferedKeys::new().with(device_key()).unwrap();

    let result = database.transaction(|writes| {
        store_in(writes, &root_key, &from, &new_grant)?;
        offered_keys::replace_in(writes, Some(&not_stored), &OfferedKeys::new())
    });

    assert!(matches!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged))
    ));
    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_none()
    );
    assert_eq!(offered_keys::load(&database).unwrap(), Some(set));
}

#[test]
fn a_grant_that_conflicts_rolls_back_the_removal_of_the_offered_key() {
    let (root_key, database_key, _) = real_keys("offered keys password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 1),
    )
    .unwrap();
    let key = device_key();
    let set = OfferedKeys::new().with(key).unwrap();
    offered_keys::replace(&database, None, &set).unwrap();
    let conflicting = received_grant(&public, mailbox_id, 1);

    let result = database.transaction(|writes| {
        offered_keys::replace_in(writes, Some(&set), &set.without(&key))?;
        store_in(writes, &root_key, &from, &conflicting).map(|_| ())
    });

    assert!(matches!(
        result,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict))
    ));
    assert_eq!(offered_keys::load(&database).unwrap(), Some(set));
}
