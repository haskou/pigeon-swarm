// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents in the `SQLCipher` database (ADR 0021 section
//! 2.5): an account added by a user action is in the set after a restart, an
//! account never added is not, and a record that is not exactly what the store
//! writes is refused whole and never written over.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mailbox_common;

use mailbox_common::{hex, new_database, real_keys, reopen};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_store::correspondents::{add, add_carried_in, add_in, contains};
use pigeon_store::error::{ContactError, StoreError};

const SEED_ONE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_TWO: &[u8] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "correspondents test password";

/// The account of `seed`, from the product signer over its two keys.
fn account_of(seed: &[u8]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

fn record_name(account_id: &AccountId) -> String {
    format!("correspondent.v1.{}", hex(account_id.as_bytes()))
}

#[test]
fn a_correspondent_record_round_trips() {
    let (root_key, database_key, wrapped) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);

    add(&database, &accepted).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    assert!(contains(&database, &accepted).unwrap());
    assert_eq!(
        database
            .get(&record_name(&accepted))
            .unwrap()
            .unwrap()
            .as_slice(),
        [1_u8].as_slice(),
        "the record is the one format byte under the lower-case hex name"
    );
}

#[test]
fn an_account_never_added_is_not_a_correspondent() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    add(&database, &account_of(SEED_ONE)).unwrap();

    assert!(!contains(&database, &account_of(SEED_TWO)).unwrap());
}

#[test]
fn adding_a_correspondent_twice_changes_nothing() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);
    add(&database, &accepted).unwrap();

    add(&database, &accepted).unwrap();

    assert!(contains(&database, &accepted).unwrap());
    assert_eq!(
        database
            .names_with_prefix("correspondent.v1.")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_correspondent_record_with_a_trailing_byte_is_refused_whole() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let damaged = account_of(SEED_ONE);
    database.put(&record_name(&damaged), &[1, 0]).unwrap();

    assert_eq!(
        contains(&database, &damaged),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed)),
        "a damaged record is never read as not a correspondent"
    );
    assert_eq!(
        add(&database, &damaged),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
    assert_eq!(
        database
            .get(&record_name(&damaged))
            .unwrap()
            .unwrap()
            .as_slice(),
        [1_u8, 0].as_slice(),
        "nothing is written over a damaged record"
    );
}

#[test]
fn a_correspondent_record_of_an_unknown_format_is_refused() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let unknown = account_of(SEED_ONE);
    let empty = account_of(SEED_TWO);
    database.put(&record_name(&unknown), &[2]).unwrap();
    database.put(&record_name(&empty), &[]).unwrap();

    assert_eq!(
        contains(&database, &unknown),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
    assert_eq!(
        contains(&database, &empty),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
}

#[test]
fn add_in_rolls_back_with_its_transaction() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);

    let rolled_back = database.transaction(|transaction| {
        add_in(transaction, &accepted)?;
        Err::<(), _>(StoreError::Contact(ContactError::ContactChanged))
    });

    assert_eq!(
        rolled_back,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(!contains(&database, &accepted).unwrap());
    database
        .transaction(|transaction| add_in(transaction, &accepted))
        .unwrap();
    assert!(contains(&database, &accepted).unwrap());
}

#[test]
fn a_carried_account_is_the_record_of_its_account() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let carried = account_of(SEED_ONE);

    database
        .transaction(|transaction| add_carried_in(transaction, carried.as_bytes()))
        .unwrap();

    assert!(
        contains(&database, &carried).unwrap(),
        "the account verified from a key finds the record written from its bytes"
    );
    assert_eq!(
        database
            .get(&record_name(&carried))
            .unwrap()
            .unwrap()
            .as_slice(),
        [1_u8].as_slice(),
        "the same name and the same value as `add_in`"
    );
    assert!(!contains(&database, &account_of(SEED_TWO)).unwrap());
}

#[test]
fn a_carried_account_that_is_already_a_correspondent_changes_nothing() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);
    add(&database, &accepted).unwrap();

    database
        .transaction(|transaction| add_carried_in(transaction, accepted.as_bytes()))
        .unwrap();

    assert_eq!(
        database
            .names_with_prefix("correspondent.v1.")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn add_carried_in_rolls_back_with_its_transaction() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let carried = account_of(SEED_ONE);

    let rolled_back = database.transaction(|transaction| {
        add_carried_in(transaction, carried.as_bytes())?;
        Err::<(), _>(StoreError::Contact(ContactError::ContactChanged))
    });

    assert_eq!(
        rolled_back,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(!contains(&database, &carried).unwrap());
}

#[test]
fn add_carried_in_refuses_a_malformed_stored_record_and_keeps_it() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let damaged = account_of(SEED_ONE);
    database.put(&record_name(&damaged), &[1, 0]).unwrap();

    let refused =
        database.transaction(|transaction| add_carried_in(transaction, damaged.as_bytes()));

    assert_eq!(
        refused,
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
    assert_eq!(
        database
            .get(&record_name(&damaged))
            .unwrap()
            .unwrap()
            .as_slice(),
        [1_u8, 0].as_slice(),
        "nothing is written over a damaged record"
    );
}
