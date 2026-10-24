// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed private prekeys in the `SQLCipher` database (PS-421, PS-450): they are
//! written once, load back after a restart, are replaced only by a
//! compare-and-swap, and a record that does not open for the device's ids is a
//! store error, not a wrong password.
//!
//! Every key comes from the real chain: `create_password_only` (Argon2id at
//! 256 MiB), `create_database_key`, a real `SQLCipher` file, real libsignal
//! prekeys sealed with AES-256-GCM. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::{
    MAX_HELD_ONE_TIME_PREKEYS, PrivatePrekeys, generate_static_prekeys_with_registration_id,
};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::private_prekeys::{self, HeldPrekeys};

const RECORD_NAME: &str = "prekeys.private.v1";

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

struct CountingClock(AtomicU64);

impl MonotonicClock for CountingClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

/// A real root key, its wrapped database key and the database key itself.
fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    let _lock = exclusive_memory_lock();
    let password = Password::for_set("private prekeys test password").unwrap();
    let (memory, clock, gate) = (
        UnknownMemory,
        CountingClock(AtomicU64::new(0)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
    };
    let (root_key, _) = create_password_only(&password, &environment).unwrap();
    let (database_key, wrapped) = create_database_key(&root_key).unwrap();
    (root_key, database_key, wrapped)
}

fn new_database(directory: &tempfile::TempDir, key: &DatabaseKey) -> (PathBuf, Database) {
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, key).unwrap();
    (path, database)
}

/// Closes and reopens the database the way a restart does.
fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

fn registration(id: u32) -> RegistrationId {
    RegistrationId::new(id).unwrap()
}

/// Real signed, Kyber and `one_time` one-time prekeys for the given pair of ids.
fn prekeys(device_id: u8, registration_id: u32, one_time: usize) -> PrivatePrekeys {
    let identity = Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .unwrap()
    .identity()
    .unwrap();
    let (_, mut private) = generate_static_prekeys_with_registration_id(
        &identity,
        device(device_id),
        registration(registration_id),
        &FixedClock,
    )
    .unwrap();
    let (_, secrets) = generate_one_time_prekeys(one_time, &|_| false).unwrap();
    private.add_one_time_prekeys(secrets);
    private
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

#[test]
fn a_profile_without_private_prekeys_loads_none() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);

    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1)).unwrap();

    assert!(loaded.is_none());
}

#[test]
fn kept_private_prekeys_load_back_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let kept = prekeys(1, 7, 12);
    private_prekeys::keep(&database, &root_key, &kept).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();

    assert_eq!(
        sorted(loaded.one_time_prekey_ids()),
        sorted(kept.one_time_prekey_ids())
    );
    assert_eq!(loaded.one_time_prekey_ids().len(), 12);
}

#[test]
fn the_stored_record_is_a_sealed_version_one_record_longer_than_its_overhead() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let kept = prekeys(1, 7, 3);

    private_prekeys::keep(&database, &root_key, &kept).unwrap();

    let record = database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(record[0], 1, "format version first");
    // Version, nonce, tag, signed prekey, Kyber prekey, count and 3 one-time
    // prekeys: the record is longer than its overhead and carries a ciphertext.
    assert!(record.len() > 1 + 12 + 16 + 3 * 69);
}

#[test]
fn a_second_set_is_refused_and_the_first_record_is_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 4)).unwrap();
    let stored = database.get(RECORD_NAME).unwrap().unwrap().to_vec();

    let refused = private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 5));

    assert_eq!(refused.unwrap_err(), StoreError::PrivatePrekeysAlreadyHeld);
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn a_set_above_the_cap_cannot_be_kept() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let mut too_many = prekeys(1, 7, MAX_HELD_ONE_TIME_PREKEYS);
    let (_, more) = generate_one_time_prekeys(1, &|_| false).unwrap();
    too_many.add_one_time_prekeys(more);

    let refused = private_prekeys::keep(&database, &root_key, &too_many);

    assert_eq!(
        refused.unwrap_err(),
        StoreError::Protection(LocalProtectionError::TooManyOneTimePrekeys)
    );
    assert!(database.get(RECORD_NAME).unwrap().is_none());
}

#[test]
fn a_record_sealed_for_another_registration_id_is_a_store_error_not_a_wrong_password() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(8), device(1))
        .err()
        .unwrap();

    assert_eq!(error, StoreError::PrivatePrekeysDoNotOpen);
}

#[test]
fn a_record_sealed_for_another_device_id_is_a_store_error_not_a_wrong_password() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(2))
        .err()
        .unwrap();

    assert_eq!(error, StoreError::PrivatePrekeysDoNotOpen);
}

#[test]
fn a_record_of_an_unknown_format_version_keeps_the_version_error() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();
    let mut record = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    record[0] = 2;
    database.put(RECORD_NAME, &record).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .err()
        .unwrap();

    assert_eq!(
        error,
        StoreError::Protection(LocalProtectionError::FormatVersionUnknown)
    );
}

#[test]
fn an_edited_record_is_a_store_error_and_is_not_rewritten() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    private_prekeys::keep(&database, &root_key, &prekeys(1, 7, 2)).unwrap();
    let mut record = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    let last = record.len() - 1;
    record[last] ^= 1;
    database.put(RECORD_NAME, &record).unwrap();

    let error = private_prekeys::load(&database, &root_key, registration(7), device(1))
        .err()
        .unwrap();

    assert_eq!(error, StoreError::PrivatePrekeysDoNotOpen);
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), record);
}

// --- Replacing the held set (PS-450) ---

/// A set sealed and kept, the first two of its one-time prekey ids, and the
/// sealed bytes as stored.
fn kept_set(database: &Database, root_key: &RootKey, one_time: usize) -> (Vec<u32>, Vec<u8>) {
    let kept = prekeys(1, 7, one_time);
    private_prekeys::keep(database, root_key, &kept).unwrap();
    let stored = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    (kept.one_time_prekey_ids(), stored)
}

/// Loads the set with its seal and removes the one-time prekey `id`.
fn without(
    database: &Database,
    root_key: &RootKey,
    id: u32,
) -> (PrivatePrekeys, zeroize::Zeroizing<Vec<u8>>) {
    let HeldPrekeys {
        prekeys: mut set,
        sealed,
    } = private_prekeys::load_with_seal(database, root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    assert!(set.remove_one_time_prekey(id));
    (set, sealed)
}

fn replace(
    database: &Database,
    root_key: &RootKey,
    expected: &[u8],
    set: &PrivatePrekeys,
) -> Result<(), StoreError> {
    private_prekeys::replace(
        database,
        root_key,
        registration(7),
        device(1),
        expected,
        set,
    )
}

fn held_ids(database: &Database, root_key: &RootKey) -> Vec<u32> {
    sorted(
        private_prekeys::load(database, root_key, registration(7), device(1))
            .unwrap()
            .unwrap()
            .one_time_prekey_ids(),
    )
}

#[test]
fn load_with_seal_returns_the_stored_bytes_next_to_the_set() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 3);

    let HeldPrekeys {
        prekeys: set,
        sealed,
    } = private_prekeys::load_with_seal(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();

    assert_eq!(*sealed, stored);
    assert_eq!(sorted(set.one_time_prekey_ids()), sorted(ids));
}

#[test]
fn a_set_with_a_spent_prekey_removed_replaces_the_record_and_survives_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 4);
    let (set, sealed) = without(&database, &root_key, ids[1]);

    replace(&database, &root_key, &sealed, &set).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let mut expected = ids;
    expected.remove(1);
    assert_eq!(held_ids(&database, &root_key), sorted(expected));
    assert_ne!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn of_two_handles_that_read_the_same_record_exactly_one_replace_wins() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let (ids, _) = kept_set(&first, &root_key, 5);
    let (first_set, first_sealed) = without(&first, &root_key, ids[0]);
    let (second_set, second_sealed) = without(&second, &root_key, ids[1]);

    let winner = replace(&first, &root_key, &first_sealed, &first_set);
    let loser = replace(&second, &root_key, &second_sealed, &second_set);

    assert_eq!(winner, Ok(()));
    assert_eq!(loser, Err(StoreError::PrivatePrekeysChanged));
    // The record is the winner's: the key the loser tried to drop is still held.
    let mut expected = ids;
    expected.remove(0);
    assert_eq!(held_ids(&second, &root_key), sorted(expected));
}

#[test]
fn two_threads_racing_to_replace_the_same_record_have_exactly_one_winner() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let (ids, _) = kept_set(&first, &root_key, 5);
    let attempts = [(first, ids[0]), (second, ids[1])].map(|(database, id)| {
        let (set, sealed) = without(&database, &root_key, id);
        (database, set, sealed)
    });
    let barrier = std::sync::Barrier::new(2);

    // A `Database` is `Send` but not `Sync`: each thread owns its handle and
    // gives it back.
    let results: Vec<(Database, Result<(), StoreError>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = attempts
            .into_iter()
            .map(|(database, set, sealed)| {
                let (barrier, root_key) = (&barrier, &root_key);
                scope.spawn(move || {
                    barrier.wait();
                    let outcome = replace(&database, root_key, &sealed, &set);
                    (database, outcome)
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });

    let outcomes: Vec<_> = results.iter().map(|(_, outcome)| *outcome).collect();
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&Err(StoreError::PrivatePrekeysChanged)));
    assert_eq!(held_ids(&results[0].0, &root_key).len(), 4);
}

#[test]
fn a_stale_expected_record_loses_and_leaves_the_stored_one_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 3);
    let (set, mut sealed) = without(&database, &root_key, ids[0]);
    sealed[0] ^= 0xFF;

    let outcome = replace(&database, &root_key, &sealed, &set);

    assert_eq!(outcome, Err(StoreError::PrivatePrekeysChanged));
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn replacing_a_record_that_is_not_there_writes_nothing() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = prekeys(1, 7, 2);

    let outcome = replace(&database, &root_key, b"anything", &set);

    assert_eq!(outcome, Err(StoreError::PrivatePrekeysChanged));
    assert!(database.get(RECORD_NAME).unwrap().is_none());
}

#[test]
fn a_set_made_for_another_device_cannot_replace_the_record() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (_, stored) = kept_set(&database, &root_key, 3);

    let outcome = replace(&database, &root_key, &stored, &prekeys(1, 8, 3));

    assert_eq!(outcome, Err(StoreError::PrivatePrekeysNotForThisDevice));
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn a_replacement_above_the_cap_is_refused_and_the_record_is_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (_, stored) = kept_set(&database, &root_key, MAX_HELD_ONE_TIME_PREKEYS);
    let HeldPrekeys {
        prekeys: mut set,
        sealed,
    } = private_prekeys::load_with_seal(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    let (_, more) = generate_one_time_prekeys(1, &|_| false).unwrap();
    set.add_one_time_prekeys(more);

    let outcome = replace(&database, &root_key, &sealed, &set);

    assert_eq!(
        outcome,
        Err(StoreError::Protection(
            LocalProtectionError::TooManyOneTimePrekeys
        ))
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn room_is_still_checked_against_the_held_count_of_a_loaded_set() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    kept_set(&database, &root_key, MAX_HELD_ONE_TIME_PREKEYS);
    let held = held_ids(&database, &root_key).len();

    assert_eq!(held, MAX_HELD_ONE_TIME_PREKEYS);
    assert_eq!(
        private_prekeys::ensure_room(held, 1),
        Err(StoreError::HeldPrekeysOverCap)
    );
    assert_eq!(private_prekeys::ensure_room(held - 10, 10), Ok(()));
}
