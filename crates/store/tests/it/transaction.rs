// SPDX-License-Identifier: AGPL-3.0-only
//! `Database::transaction` (PS-482): several record writes commit together or
//! not at all. Real `SQLCipher` files with real keys; a second handle on the
//! same file stands for another process. The negative tests are the point: a
//! lost compare-and-swap, or any error of the closure, leaves none of the
//! writes behind.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod sessions_table;

use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::contacts::{self, ContactRecord, SignedRecord, load};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, IdentityError, PrekeyError, StoreError};

const ALICE_SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A profile database on disk with its keys, so it can be reopened.
struct Profile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    root_key: RootKey,
    wrapped: WrappedDatabaseKey,
    database: Database,
}

impl Profile {
    fn new() -> Self {
        let password = Password::for_set("transaction test password").unwrap();
        let (memory, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Optional,
            memory: &memory,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
            kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
        };
        let (root_key, _) = create_password_only(&password, &environment).unwrap();
        let (database_key, wrapped): (DatabaseKey, WrappedDatabaseKey) =
            create_database_key(&root_key).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// A second handle on the same file, as another process has it.
    fn second_handle(&self) -> Database {
        open(&self.path, &self.root_key, &self.wrapped)
    }

    /// Closes and reopens the database the way a restart does.
    fn restart(&mut self) {
        self.database = open(&self.path, &self.root_key, &self.wrapped);
    }
}

fn open(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

/// The account of `seed` and the ML-DSA-87 key a contact of it is pinned to,
/// from the product signer over its two keys.
fn account_of(seed: &[u8]) -> (AccountId, IdentityPqPublicKey) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let keys = signer.keys();
    (*keys.account_id(), keys.identity_pq_public_key().clone())
}

fn contact(pin: &IdentityPqPublicKey, version: u64) -> ContactRecord {
    ContactRecord::new(
        pin.clone(),
        SignedRecord::new(version, b"doc".to_vec()).unwrap(),
        SignedRecord::new(version, b"list".to_vec()).unwrap(),
    )
}

fn value(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|bytes| bytes.to_vec())
}

#[test]
fn a_transaction_stores_all_its_writes() {
    let profile = Profile::new();
    profile
        .database
        .transaction(|writes| {
            assert!(writes.put_if_absent("a", b"1")?);
            assert!(writes.put_if_absent("b", b"2")?);
            Ok(())
        })
        .unwrap();
    assert_eq!(value(&profile.database, "a"), Some(b"1".to_vec()));
    assert_eq!(value(&profile.database, "b"), Some(b"2".to_vec()));
}

#[test]
fn a_committed_transaction_survives_a_restart() {
    let mut profile = Profile::new();
    profile
        .database
        .transaction(|writes| writes.put_if_absent("a", b"1").map(|_| ()))
        .unwrap();
    profile.restart();
    assert_eq!(value(&profile.database, "a"), Some(b"1".to_vec()));
}

#[test]
fn a_lost_compare_and_swap_rolls_back_the_writes_before_it() {
    let profile = Profile::new();
    profile.database.put("b", b"old").unwrap();

    let result = profile.database.transaction(|writes| {
        assert!(writes.put_if_absent("a", b"1")?);
        // `b` does not hold what the caller read: the swap is lost.
        if writes.replace_if("b", b"read earlier", b"new")? {
            Ok(())
        } else {
            Err(StoreError::Contact(ContactError::ContactChanged))
        }
    });

    assert_eq!(
        result.err(),
        Some(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_eq!(
        value(&profile.database, "a"),
        None,
        "the first write is gone"
    );
    assert_eq!(value(&profile.database, "b"), Some(b"old".to_vec()));
}

#[test]
fn another_handle_writing_between_the_read_and_the_transaction_loses_the_swap_and_all_writes() {
    let profile = Profile::new();
    profile.database.put("b", b"read").unwrap();
    let read = value(&profile.database, "b").unwrap();
    let other = profile.second_handle();
    other.put("b", b"written by another handle").unwrap();

    let result = profile.database.transaction(|writes| {
        assert!(writes.put_if_absent("a", b"1")?);
        if writes.replace_if("b", &read, b"mine")? {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    });

    assert_eq!(
        result.err(),
        Some(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    );
    assert_eq!(value(&profile.database, "a"), None);
    assert_eq!(
        value(&profile.database, "b"),
        Some(b"written by another handle".to_vec())
    );
}

#[test]
fn an_error_of_the_closure_is_returned_as_it_is_and_stores_nothing() {
    let profile = Profile::new();
    let result: Result<(), StoreError> = profile.database.transaction(|writes| {
        writes.put_if_absent("a", b"1")?;
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    });
    assert_eq!(
        result.err(),
        Some(StoreError::Identity(IdentityError::AccountMismatch))
    );
    assert_eq!(value(&profile.database, "a"), None);
    // The database is usable afterwards: no transaction was left open.
    profile.database.put("a", b"after").unwrap();
    assert_eq!(value(&profile.database, "a"), Some(b"after".to_vec()));
}

#[test]
fn a_contact_and_a_record_are_stored_together_by_replace_in() {
    let profile = Profile::new();
    let (account_id, pin) = account_of(ALICE_SEED);
    profile
        .database
        .transaction(|writes| {
            contacts::replace_in(writes, &account_id, None, &contact(&pin, 1))?;
            writes.put_if_absent("other", b"x").map(|_| ())
        })
        .unwrap();
    assert!(load(&profile.database, &account_id).unwrap().is_some());
    assert_eq!(value(&profile.database, "other"), Some(b"x".to_vec()));
}

#[test]
fn a_contact_written_in_a_transaction_is_rolled_back_when_a_later_swap_is_lost() {
    let profile = Profile::new();
    let (account_id, pin) = account_of(ALICE_SEED);
    profile.database.put("other", b"changed").unwrap();

    let result = profile.database.transaction(|writes| {
        contacts::replace_in(writes, &account_id, None, &contact(&pin, 1))?;
        if writes.replace_if("other", b"read earlier", b"x")? {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    });

    assert_eq!(
        result.err(),
        Some(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    );
    assert!(
        load(&profile.database, &account_id).unwrap().is_none(),
        "the contact is not stored when the other write is lost"
    );
}

#[test]
fn replace_in_reports_a_contact_that_changed_like_replace() {
    let profile = Profile::new();
    let (account_id, pin) = account_of(ALICE_SEED);
    contacts::replace(&profile.database, &account_id, None, &contact(&pin, 1)).unwrap();

    // Expecting no contact while one is stored: the same ContactChanged.
    let result = profile
        .database
        .transaction(|writes| contacts::replace_in(writes, &account_id, None, &contact(&pin, 2)));

    assert_eq!(
        result.err(),
        Some(StoreError::Contact(ContactError::ContactChanged))
    );
    let stored = load(&profile.database, &account_id).unwrap().unwrap();
    assert!(
        stored == contact(&pin, 1),
        "the stored contact is unchanged"
    );
}

#[test]
fn a_delete_in_a_transaction_is_stored_with_the_commit_and_rolled_back_with_an_error() {
    let profile = Profile::new();
    profile.database.put("record.a", b"a").unwrap();
    profile.database.put("record.b", b"b").unwrap();

    let rolled_back: Result<(), StoreError> = profile.database.transaction(|transaction| {
        assert!(transaction.delete("record.a")?);
        Err(StoreError::Contact(ContactError::ContactChanged))
    });
    assert_eq!(
        rolled_back,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_eq!(value(&profile.database, "record.a"), Some(b"a".to_vec()));

    let removed = profile
        .database
        .transaction(|transaction| {
            Ok((
                transaction.delete("record.a")?,
                transaction.delete("record.c")?,
            ))
        })
        .unwrap();
    assert_eq!(removed, (true, false));
    assert_eq!(value(&profile.database, "record.a"), None);
    assert_eq!(value(&profile.database, "record.b"), Some(b"b".to_vec()));
}

#[test]
fn delete_if_present_removes_only_while_the_required_record_is_stored() {
    let profile = Profile::new();
    profile.database.put("record.old", b"old").unwrap();

    let without_successor = profile
        .database
        .transaction(|transaction| transaction.delete_if_present("record.old", "record.new"))
        .unwrap();
    assert!(!without_successor);
    assert_eq!(
        value(&profile.database, "record.old"),
        Some(b"old".to_vec())
    );

    let with_successor = profile
        .database
        .transaction(|transaction| {
            assert!(transaction.put_if_absent("record.new", b"new")?);
            transaction.delete_if_present("record.old", "record.new")
        })
        .unwrap();
    assert!(
        with_successor,
        "the statement sees the write of its own transaction"
    );
    assert_eq!(value(&profile.database, "record.old"), None);
    assert_eq!(
        value(&profile.database, "record.new"),
        Some(b"new".to_vec())
    );
}
