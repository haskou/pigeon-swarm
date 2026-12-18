// SPDX-License-Identifier: AGPL-3.0-only
//! The records a profile keeps about its account and its used one-time prekey
//! ids: the binding to one account, and the set of ids the device
//! never draws twice (ADR 0014 section 2.6 rule 4).
//!
//! Every key comes from the real chain: `create_password_only` (Argon2id at
//! 256 MiB), `create_database_key` and a real `SQLCipher` file. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use crate::shared::{self, reopen};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, WrappedDatabaseKey};
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;
use pigeon_crypto::prekeys::MAX_PREKEY_ID;
use pigeon_crypto::seed::Seed;
use pigeon_store::account_binding::{
    account_of_seed, bind_or_check, bind_with_sealed_seed, check_bound, check_bound_to,
    sealed_seed, stored_account,
};
use pigeon_store::database::Database;
use pigeon_store::error::{IdentityError, PrekeyError, StoreError};
use pigeon_store::prekey_ids::UsedPrekeyIds;

const SEED_ONE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_TWO: &[u8] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const ACCOUNT_RECORD: &str = "account.id.v1";
const SEALED_SEED_RECORD: &str = "seed.sealed.v1";

fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    shared::real_keys("profile records test password")
}

fn new_database() -> (
    tempfile::TempDir,
    PathBuf,
    Database,
    RootKey,
    WrappedDatabaseKey,
) {
    let (root_key, key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = shared::new_database(&directory, &key);
    (directory, path, database, root_key, wrapped)
}

/// The account of `seed`, from the product signer over its two keys.
fn account_of(seed: &[u8]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

#[test]
fn a_profile_binds_to_the_account_of_its_first_open_and_accepts_it_again() {
    let (_directory, path, database, root_key, wrapped) = new_database();
    let account = account_of(SEED_ONE);

    bind_or_check(&database, &account).unwrap();
    drop(database);

    let reopened = reopen(&path, &root_key, &wrapped);
    bind_or_check(&reopened, &account).unwrap();
}

#[test]
fn a_profile_refuses_the_account_of_another_seed_and_keeps_its_binding() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    bind_or_check(&database, &account_of(SEED_ONE)).unwrap();
    let stored = database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec();

    let error = bind_or_check(&database, &account_of(SEED_TWO))
        .err()
        .unwrap();

    assert_eq!(error, StoreError::Identity(IdentityError::AccountMismatch));
    assert_eq!(
        database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec(),
        stored
    );
    bind_or_check(&database, &account_of(SEED_ONE)).unwrap();
}

#[test]
fn a_malformed_account_record_is_an_error_and_is_not_rewritten() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    database.put(ACCOUNT_RECORD, &[7; 31]).unwrap();

    let error = bind_or_check(&database, &account_of(SEED_ONE))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Identity(IdentityError::AccountRecordMalformed)
    );
    assert_eq!(
        database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec(),
        vec![7; 31]
    );
}

#[test]
fn the_check_accepts_the_bound_account_and_refuses_another_without_writing() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    bind_or_check(&database, &account_of(SEED_ONE)).unwrap();
    let stored = database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec();

    check_bound(&database, &account_of(SEED_ONE)).unwrap();
    let error = check_bound(&database, &account_of(SEED_TWO)).err().unwrap();

    assert_eq!(error, StoreError::Identity(IdentityError::AccountMismatch));
    assert_eq!(
        database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec(),
        stored
    );
}

#[test]
fn the_check_refuses_a_profile_that_was_never_bound_and_binds_nothing() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();

    let error = check_bound(&database, &account_of(SEED_ONE)).err().unwrap();

    assert_eq!(
        error,
        StoreError::Identity(IdentityError::AccountRecordMalformed)
    );
    assert_eq!(stored_account(&database).unwrap(), None);
}

#[test]
fn the_check_of_a_seed_follows_the_account_of_that_seed() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    bind_or_check(&database, &account_of(SEED_ONE)).unwrap();
    let one = Seed::from_provisioning(SEED_ONE).unwrap();
    let two = Seed::from_provisioning(SEED_TWO).unwrap();

    check_bound_to(&database, &one).unwrap();
    let error = check_bound_to(&database, &two).err().unwrap();

    assert_eq!(error, StoreError::Identity(IdentityError::AccountMismatch));
    assert_eq!(account_of_seed(&one).unwrap(), account_of(SEED_ONE));
    assert_ne!(account_of_seed(&two).unwrap(), account_of(SEED_ONE));
}

#[test]
fn a_new_profile_has_no_used_prekey_ids() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    let used = UsedPrekeyIds::load(&database).unwrap();
    assert!(used.is_empty());
    assert!(!used.contains(1));
}

#[test]
fn recorded_prekey_ids_are_still_used_after_a_restart() {
    let (_directory, path, database, root_key, wrapped) = new_database();
    let mut used = UsedPrekeyIds::load(&database).unwrap();
    used.record(&database, [1, 4_660, MAX_PREKEY_ID]).unwrap();
    assert!(used.contains(4_660));
    drop(database);

    let reloaded = UsedPrekeyIds::load(&reopen(&path, &root_key, &wrapped)).unwrap();

    assert_eq!(reloaded.len(), 3);
    for id in [1, 4_660, MAX_PREKEY_ID] {
        assert!(reloaded.contains(id), "id {id} was lost");
    }
    assert!(!reloaded.contains(2));
}

#[test]
fn recording_an_id_twice_keeps_one_record() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    let mut used = UsedPrekeyIds::load(&database).unwrap();
    used.record(&database, [9]).unwrap();
    used.record(&database, [9, 10]).unwrap();
    assert_eq!(UsedPrekeyIds::load(&database).unwrap().len(), 2);
}

#[test]
fn recording_reports_the_ids_that_were_already_recorded() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    let mut used = UsedPrekeyIds::load(&database).unwrap();
    assert_eq!(used.record(&database, [9, 10]).unwrap(), Vec::<u32>::new());

    let again = used.record(&database, [10, 11, 9]).unwrap();

    assert_eq!(again, [10, 9]);
    assert!(used.contains(11));
}

#[test]
fn of_two_handles_claiming_the_same_id_only_the_first_owns_it() {
    let (_directory, path, first, root_key, wrapped) = new_database();
    let second = reopen(&path, &root_key, &wrapped);
    // Both sets were loaded while the profile was empty, as two live
    // processes would have.
    let mut from_first = UsedPrekeyIds::load(&first).unwrap();
    let mut from_second = UsedPrekeyIds::load(&second).unwrap();
    assert!(!from_first.contains(777) && !from_second.contains(777));

    assert!(from_first.claim(&first, 777).unwrap());
    assert!(!from_second.claim(&second, 777).unwrap());

    // The loser now knows the id is taken, and nothing was recorded twice.
    assert!(from_second.contains(777));
    assert_eq!(UsedPrekeyIds::load(&second).unwrap().len(), 1);
}

#[test]
fn a_claim_outside_the_range_records_nothing() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    let mut used = UsedPrekeyIds::load(&database).unwrap();
    for bad in [0, MAX_PREKEY_ID + 1] {
        assert_eq!(
            used.claim(&database, bad).err().unwrap(),
            StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange)
        );
    }
    assert!(used.is_empty());
    assert!(UsedPrekeyIds::load(&database).unwrap().is_empty());
}

#[test]
fn two_handles_recording_ids_do_not_lose_each_others() {
    let (_directory, path, first, root_key, wrapped) = new_database();
    let second = reopen(&path, &root_key, &wrapped);
    let mut from_first = UsedPrekeyIds::load(&first).unwrap();
    let mut from_second = UsedPrekeyIds::load(&second).unwrap();

    from_first.record(&first, [100, 101]).unwrap();
    from_second.record(&second, [200]).unwrap();

    let merged = UsedPrekeyIds::load(&first).unwrap();
    assert_eq!(merged.len(), 3);
    assert!([100, 101, 200].iter().all(|id| merged.contains(*id)));
}

#[test]
fn an_id_outside_the_range_records_nothing() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    let mut used = UsedPrekeyIds::load(&database).unwrap();
    for bad in [0, MAX_PREKEY_ID + 1, u32::MAX] {
        let error = used.record(&database, [5, bad]).err().unwrap();
        assert_eq!(error, StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
    }
    assert!(used.is_empty());
    assert!(UsedPrekeyIds::load(&database).unwrap().is_empty());
}

#[test]
fn a_record_name_that_is_not_the_canonical_name_of_an_id_is_refused() {
    for name in [
        "prekey.used.v1.0000zz",  // not hexadecimal
        "prekey.used.v1.000000",  // id 0
        "prekey.used.v1.1000000", // seven digits, above the range
        "prekey.used.v1.0000AB",  // upper case: a second name for 0xab
        "prekey.used.v1.+000ab",  // a sign
        "prekey.used.v1.ab",      // short form
        "prekey.used.v1.",        // no digits
    ] {
        let (_directory, _path, database, _root_key, _wrapped) = new_database();
        database.put(name, &[]).unwrap();
        let error = UsedPrekeyIds::load(&database).err().unwrap();
        assert_eq!(
            error,
            StoreError::Prekey(PrekeyError::PrekeyIdsMalformed),
            "name {name:?}"
        );
    }
}

fn sealed(seed: &[u8], root_key: &RootKey) -> SealedSeed {
    SealedSeed::seal(&Seed::from_provisioning(seed).unwrap(), root_key).unwrap()
}

#[test]
fn the_binding_and_the_sealed_seed_are_stored_together_and_reopen() {
    let (_directory, path, database, root_key, wrapped) = new_database();
    let account = account_of(SEED_ONE);
    let record = sealed(SEED_ONE, &root_key);

    bind_with_sealed_seed(&database, &account, &record).unwrap();
    drop(database);

    let reopened = reopen(&path, &root_key, &wrapped);
    let bound = stored_account(&reopened).unwrap().unwrap();
    assert_eq!(&bound, account.as_bytes());
    let stored = sealed_seed(&reopened).unwrap().unwrap();
    assert!(stored == record);
    let seed = stored.open(&root_key, &bound).unwrap();
    assert_eq!(signer_account_of(&seed), account);
}

#[test]
fn a_profile_of_another_account_stores_neither_record() {
    let (_directory, _path, database, root_key, _wrapped) = new_database();
    bind_or_check(&database, &account_of(SEED_TWO)).unwrap();
    let before = database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec();

    let error = bind_with_sealed_seed(
        &database,
        &account_of(SEED_ONE),
        &sealed(SEED_ONE, &root_key),
    )
    .err()
    .unwrap();

    assert_eq!(error, StoreError::Identity(IdentityError::AccountMismatch));
    assert!(database.get(SEALED_SEED_RECORD).unwrap().is_none());
    assert_eq!(
        database.get(ACCOUNT_RECORD).unwrap().unwrap().to_vec(),
        before
    );
}

#[test]
fn a_stored_sealed_seed_is_never_replaced() {
    let (_directory, _path, database, root_key, _wrapped) = new_database();
    let account = account_of(SEED_ONE);
    let first = sealed(SEED_ONE, &root_key);
    bind_with_sealed_seed(&database, &account, &first).unwrap();

    bind_with_sealed_seed(&database, &account, &sealed(SEED_ONE, &root_key)).unwrap();

    assert!(sealed_seed(&database).unwrap().unwrap() == first);
}

/// At the store level, the raw record is the
/// 93-byte sealed form and holds no run of the seed's bytes, so a seed stored
/// unsealed inside the page-encrypted file is still caught.
#[test]
fn the_raw_seed_record_is_the_sealed_form_and_holds_no_seed_bytes() {
    let (_directory, _path, database, root_key, _wrapped) = new_database();
    bind_with_sealed_seed(
        &database,
        &account_of(SEED_ONE),
        &sealed(SEED_ONE, &root_key),
    )
    .unwrap();

    let raw = database.get(SEALED_SEED_RECORD).unwrap().unwrap();

    assert_eq!(raw.len(), SealedSeed::LEN);
    assert_eq!(SealedSeed::LEN, 93);
    for window in SEED_ONE.windows(8) {
        assert!(!raw.windows(8).any(|stored| stored == window));
    }
}

#[test]
fn a_malformed_sealed_seed_record_is_an_error() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();
    database.put(SEALED_SEED_RECORD, &[1; 92]).unwrap();

    assert!(sealed_seed(&database).is_err());
    assert_eq!(stored_account(&database).unwrap(), None);
}

/// A planted account record of any length but 32 bytes is refused by the
/// reader with `AccountRecordMalformed` and gives no account; a planted record
/// of 32 bytes is read back as it is.
#[test]
fn a_stored_account_record_that_is_not_32_bytes_is_malformed_and_gives_no_account() {
    let (_directory, _path, database, _root_key, _wrapped) = new_database();

    for length in [0, 31, 33] {
        database.put(ACCOUNT_RECORD, &vec![7; length]).unwrap();
        assert_eq!(
            stored_account(&database).err(),
            Some(StoreError::Identity(IdentityError::AccountRecordMalformed)),
            "{length} bytes"
        );
    }
    let account = account_of(SEED_ONE);
    database.put(ACCOUNT_RECORD, account.as_bytes()).unwrap();
    assert_eq!(
        stored_account(&database).unwrap(),
        Some(*account.as_bytes())
    );
}

fn signer_account_of(seed: &Seed) -> AccountId {
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}
