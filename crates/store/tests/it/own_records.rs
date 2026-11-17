// SPDX-License-Identifier: AGPL-3.0-only
//! The records a profile published about itself in the `SQLCipher` database
//! (PS-478): the exact bytes load back after a restart, a higher version
//! replaces them in one compare-and-swap, and other bytes at a stored version
//! (a second signature of one version), a lower version, a stale read or an
//! edited stored value cannot.
//!
//! The database and its keys are real (Argon2id at 256 MiB, a `SQLCipher`
//! file). The signed record bytes are opaque to the store, which verifies
//! nothing, so the tests use plain bytes for them; the verification of real
//! signed records is in `pigeon-sdk`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// The own-device notice records (ADR 0027, PS-803) share this binary's real
// profile database and its nextest group.
mod own_device_notices;

use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::contacts::{MAX_SIGNED_RECORD_BYTES, SignedRecord};
use pigeon_store::database::Database;
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::offered_keys::{self, OfferedKeys};
use pigeon_store::own_records::{Observed, OwnRecords, load, replace, replace_in};

/// The name the store keeps the record under; pinned here so a rename is a
/// visible format change.
const RECORD_NAME: &str = "own.records.v1";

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
        let password = Password::for_set("own records test password").unwrap();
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

fn records(doc: (u64, &[u8]), list: (u64, &[u8])) -> OwnRecords {
    OwnRecords::new(
        SignedRecord::new(doc.0, doc.1.to_vec()).unwrap(),
        SignedRecord::new(list.0, list.1.to_vec()).unwrap(),
    )
}

fn assert_holds(database: &Database, doc: (u64, &[u8]), list: (u64, &[u8])) {
    let held = load(database).unwrap().expect("own records");
    assert_eq!(held.identity_doc().version(), doc.0);
    assert_eq!(held.identity_doc().bytes(), doc.1);
    assert_eq!(held.device_list().version(), list.0);
    assert_eq!(held.device_list().bytes(), list.1);
}

/// The stored value of a well-formed record, to edit.
fn encoded(doc: (u64, &[u8]), list: (u64, &[u8])) -> Vec<u8> {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records(doc, list),
        Observed::NoBaseline,
    )
    .unwrap();
    profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}

#[test]
fn a_profile_that_published_nothing_loads_none() {
    let profile = Profile::new();
    assert!(load(&profile.database).unwrap().is_none());
}

#[test]
fn the_published_bytes_load_back_exactly_after_a_restart() {
    let mut profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc v1"), (3, b"list v3")),
        Observed::NoBaseline,
    )
    .unwrap();

    profile.restart();

    assert_holds(&profile.database, (1, b"doc v1"), (3, b"list v3"));
}

#[test]
fn other_bytes_at_the_stored_version_are_refused_and_the_first_stay() {
    let profile = Profile::new();
    let first = records((1, b"doc signed once"), (1, b"list signed once"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    // The same version signed a second time has other bytes.
    let resigned_doc = records((1, b"doc signed twice"), (1, b"list signed once"));
    let resigned_list = records((1, b"doc signed once"), (1, b"list signed twice"));

    for fork in [&resigned_doc, &resigned_list] {
        assert_eq!(
            replace(&profile.database, Some(&first), fork, Observed::NoBaseline).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert_holds(
        &profile.database,
        (1, b"doc signed once"),
        (1, b"list signed once"),
    );
}

#[test]
fn the_same_bytes_again_are_accepted() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&first),
        &first,
        Observed::NoBaseline,
    )
    .unwrap();

    assert_holds(&profile.database, (1, b"doc"), (1, b"list"));
}

#[test]
fn a_higher_version_replaces_one_record_and_keeps_the_other() {
    let profile = Profile::new();
    let first = records((1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&first),
        &records((1, b"doc v1"), (2, b"list v2")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert_holds(&profile.database, (1, b"doc v1"), (2, b"list v2"));
}

#[test]
fn a_lower_version_is_refused() {
    let profile = Profile::new();
    let held = records((2, b"doc v2"), (2, b"list v2"));
    replace(&profile.database, None, &held, Observed::NoBaseline).unwrap();

    for older in [
        records((1, b"doc v1"), (2, b"list v2")),
        records((2, b"doc v2"), (1, b"list v1")),
    ] {
        assert_eq!(
            replace(&profile.database, Some(&held), &older, Observed::NoBaseline).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert_holds(&profile.database, (2, b"doc v2"), (2, b"list v2"));
}

#[test]
fn records_cannot_be_written_as_the_first_when_some_are_stored() {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc"), (1, b"list")),
        Observed::NoBaseline,
    )
    .unwrap();

    let result = replace(
        &profile.database,
        None,
        &records((1, b"other doc"), (1, b"other list")),
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (1, b"list"));
}

#[test]
fn of_two_handles_that_read_version_one_only_one_writes_version_two() {
    let profile = Profile::new();
    let first = records((1, b"doc"), (1, b"list v1"));
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();
    let other = profile.second_handle();

    replace(
        &profile.database,
        Some(&first),
        &records((1, b"doc"), (2, b"list v2 a")),
        Observed::NoBaseline,
    )
    .unwrap();
    let late = replace(
        &other,
        Some(&first),
        &records((1, b"doc"), (2, b"list v2 b")),
        Observed::NoBaseline,
    );

    assert_eq!(
        late.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2 a"));
}

#[test]
fn an_edited_stored_value_is_malformed_and_is_not_rewritten() {
    let good = encoded((1, b"doc"), (1, b"list"));
    // Format bytes 1 and 2 are the two states of the listing mark; every other
    // value is corruption.
    let mut wrong_format = good.clone();
    wrong_format[0] = 3;
    let mut zero_format = good.clone();
    zero_format[0] = 0;
    let mut trailing = good.clone();
    trailing.push(0);
    let truncated = good[..good.len() - 1].to_vec();
    let mut empty_doc = good.clone();
    empty_doc[17..21].copy_from_slice(&0_u32.to_be_bytes());
    let mut over_cap = good.clone();
    let too_long = u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).unwrap();
    over_cap[17..21].copy_from_slice(&too_long.to_be_bytes());

    for (name, edited) in [
        ("format", wrong_format),
        ("zero format", zero_format),
        ("trailing", trailing),
        ("truncated", truncated),
        ("empty doc", empty_doc),
        ("over cap", over_cap),
        ("nothing", Vec::new()),
    ] {
        let profile = Profile::new();
        profile.database.put(RECORD_NAME, &edited).unwrap();

        assert_eq!(
            load(&profile.database).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)),
            "{name}"
        );
        // A malformed stored value is not a value to compare against either.
        let over = replace(
            &profile.database,
            None,
            &records((1, b"doc"), (1, b"list")),
            Observed::NoBaseline,
        );
        assert_eq!(
            over.err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged)),
            "{name}"
        );
        assert_eq!(
            profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec(),
            edited,
            "{name}"
        );
    }
}

#[test]
fn the_largest_signed_records_are_kept_and_read_back() {
    let profile = Profile::new();
    let big = vec![7_u8; MAX_SIGNED_RECORD_BYTES];
    replace(
        &profile.database,
        None,
        &records((1, &big), (1, &big)),
        Observed::NoBaseline,
    )
    .unwrap();

    let held = load(&profile.database).unwrap().unwrap();
    assert_eq!(held.identity_doc().bytes(), big.as_slice());
    assert_eq!(held.device_list().bytes(), big.as_slice());
}

// The keep of a list and the record of the key it offers are one step (PS-710).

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

fn unconfirmed(doc: (u64, &[u8]), list: (u64, &[u8])) -> OwnRecords {
    records(doc, list).with_unconfirmed_listing()
}

#[test]
fn records_written_without_a_mark_load_as_confirmed() {
    let profile = Profile::new();
    replace(
        &profile.database,
        None,
        &records((1, b"doc"), (1, b"list")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    // Byte for byte what every record written before the mark holds.
    let stored = profile.database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(stored[0], 1);
}

#[test]
fn the_mark_is_stored_with_the_first_write_and_survives_a_restart() {
    let mut profile = Profile::new();
    replace(
        &profile.database,
        None,
        &unconfirmed((1, b"doc"), (2, b"list v2")),
        Observed::NoBaseline,
    )
    .unwrap();

    profile.restart();

    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2"));
    assert_eq!(profile.database.get(RECORD_NAME).unwrap().unwrap()[0], 2);
}

#[test]
fn the_mark_is_cleared_with_the_same_bytes() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&marked),
        &marked.clone().with_confirmed_listing(),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (2, b"list v2"));
}

#[test]
fn the_mark_is_not_cleared_by_a_write_that_also_changes_the_records() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    let result = replace(
        &profile.database,
        Some(&marked),
        &records((1, b"doc"), (3, b"list v3")),
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}

#[test]
fn a_newer_write_keeps_the_mark_when_it_carries_it() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();

    replace(
        &profile.database,
        Some(&marked),
        &unconfirmed((1, b"doc"), (3, b"list v3")),
        Observed::NoBaseline,
    )
    .unwrap();

    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
    assert_holds(&profile.database, (1, b"doc"), (3, b"list v3"));
}

#[test]
fn the_mark_is_never_set_on_records_that_were_stored_without_it() {
    let profile = Profile::new();
    let plain = records((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &plain, Observed::NoBaseline).unwrap();

    for marked in [
        plain.clone().with_unconfirmed_listing(),
        unconfirmed((1, b"doc"), (3, b"list v3")),
    ] {
        assert_eq!(
            replace(
                &profile.database,
                Some(&plain),
                &marked,
                Observed::NoBaseline
            )
            .err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
        );
    }
    assert!(
        !load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}

#[test]
fn a_swap_that_expects_the_other_mark_state_is_lost() {
    let profile = Profile::new();
    let marked = unconfirmed((1, b"doc"), (2, b"list v2"));
    replace(&profile.database, None, &marked, Observed::NoBaseline).unwrap();
    let plain = marked.clone().with_confirmed_listing();

    // The writer believes the listing is confirmed already.
    let result = replace(
        &profile.database,
        Some(&plain),
        &plain,
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert!(
        load(&profile.database)
            .unwrap()
            .unwrap()
            .listing_unconfirmed()
    );
}
