// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents in the `SQLCipher` database (ADR 0021 section
//! 2.5): an account added by a user action is in the set after a restart, an
//! account never added is not, and a record that is not exactly what the store
//! writes is refused whole and never written over.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod ways;

use crate::history::support::store_contact;
use crate::mailbox_common;
use crate::shared::plant_contact_row;

use mailbox_common::{hex, new_database, real_keys, reopen};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_store::correspondents::{
    accepted_account_ids, accepted_account_ids_in, add_carried_in, add_for_a_test, add_in,
    contains, contains_in, plant_row_for_a_test,
};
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

    add_for_a_test(&database, &accepted).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    assert!(contains(&database, &accepted).unwrap());
    assert_eq!(
        database
            .get(&record_name(&accepted))
            .unwrap()
            .unwrap()
            .as_slice(),
        [2_u8, 4].as_slice(),
        "the record is the format byte and the way under the lower-case hex name"
    );
}

#[test]
fn an_account_never_added_is_not_a_correspondent() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    add_for_a_test(&database, &account_of(SEED_ONE)).unwrap();

    assert!(!contains(&database, &account_of(SEED_TWO)).unwrap());
}

#[test]
fn adding_a_correspondent_twice_changes_nothing() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);
    add_for_a_test(&database, &accepted).unwrap();

    add_for_a_test(&database, &accepted).unwrap();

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
    plant_row_for_a_test(&database, &damaged, &[2, 1, 0]).unwrap();

    assert_eq!(
        contains(&database, &damaged),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed)),
        "a damaged record is never read as not a correspondent"
    );
    assert_eq!(
        add_for_a_test(&database, &damaged),
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
    assert_eq!(
        database
            .get(&record_name(&damaged))
            .unwrap()
            .unwrap()
            .as_slice(),
        [2_u8, 1, 0].as_slice(),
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
    plant_row_for_a_test(&database, &unknown, &[2]).unwrap();
    plant_row_for_a_test(&database, &empty, &[]).unwrap();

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
        [2_u8, 4].as_slice(),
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
    add_for_a_test(&database, &accepted).unwrap();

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
    plant_row_for_a_test(&database, &damaged, &[2, 1, 0]).unwrap();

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
        [2_u8, 1, 0].as_slice(),
        "nothing is written over a damaged record"
    );
}

fn contact_row_name(account_id: &AccountId) -> String {
    format!("contact.v1.{}", hex(account_id.as_bytes()))
}

#[test]
fn the_listing_holds_the_accepted_correspondents_that_have_a_contact_and_no_other_account() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = store_contact(&database, SEED_ONE);
    add_for_a_test(&database, &accepted).unwrap();
    let stranger = store_contact(&database, SEED_TWO);
    let no_contact = account_of(mothers::provisioning_c());
    add_for_a_test(&database, &no_contact).unwrap();
    // The row of a stranger is never read: damaged, it changes nothing.
    plant_contact_row(&database, &contact_row_name(&stranger), b"not a contact");

    let listed = accepted_account_ids(&database).unwrap();

    assert_eq!(listed.accounts, vec![accepted]);
    assert_eq!(listed.skipped, 0);
}

#[test]
fn a_damaged_correspondent_record_or_contact_row_is_skipped_and_counted() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let sound = store_contact(&database, SEED_ONE);
    add_for_a_test(&database, &sound).unwrap();
    let damaged_contact = store_contact(&database, SEED_TWO);
    add_for_a_test(&database, &damaged_contact).unwrap();
    plant_contact_row(
        &database,
        &contact_row_name(&damaged_contact),
        b"not a contact",
    );
    let damaged_record = store_contact(&database, mothers::provisioning_c());
    plant_row_for_a_test(&database, &damaged_record, &[2, 1, 0]).unwrap();

    let listed = accepted_account_ids(&database).unwrap();

    assert_eq!(listed.accounts, vec![sound]);
    assert_eq!(listed.skipped, 2, "each damaged record is counted");
}

#[test]
fn the_listing_inside_a_transaction_sees_what_that_transaction_wrote() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let account = store_contact(&database, SEED_ONE);

    let (before, after) = database
        .transaction(|transaction| {
            let before = accepted_account_ids_in(transaction)?;
            add_in(transaction, &account)?;
            Ok::<_, StoreError>((before, accepted_account_ids_in(transaction)?))
        })
        .unwrap();

    assert_eq!(before.accounts, Vec::<AccountId>::new());
    assert_eq!(after.accounts, vec![account]);
}

#[test]
fn an_empty_profile_lists_no_correspondent() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);

    let listed = accepted_account_ids(&database).unwrap();

    assert_eq!(listed.accounts, Vec::<AccountId>::new());
    assert_eq!(listed.skipped, 0);
}

#[test]
fn contains_in_reads_the_record_inside_the_transaction_that_decides() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (accepted, other) = (account_of(SEED_ONE), account_of(SEED_TWO));

    let before = database.transaction(|transaction| contains_in(transaction, &accepted));
    let inside = database.transaction(|transaction| {
        add_in(transaction, &accepted)?;
        Ok::<_, StoreError>((
            contains_in(transaction, &accepted)?,
            contains_in(transaction, &other)?,
        ))
    });

    assert!(!before.unwrap(), "an account never added");
    assert_eq!(
        inside.unwrap(),
        (true, false),
        "the write of the same transaction is seen"
    );
    assert!(
        database
            .transaction(|transaction| contains_in(transaction, &accepted))
            .unwrap()
    );
}

#[test]
fn contains_in_refuses_a_record_that_does_not_read_back() {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let accepted = account_of(SEED_ONE);
    add_for_a_test(&database, &accepted).unwrap();
    plant_row_for_a_test(&database, &accepted, &[2, 1, 0]).unwrap();

    let read = database.transaction(|transaction| contains_in(transaction, &accepted));

    assert_eq!(
        read,
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
}
