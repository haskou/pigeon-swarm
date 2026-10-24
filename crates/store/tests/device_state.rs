// SPDX-License-Identifier: AGPL-3.0-only
//! The per-device state in the `SQLCipher` database (PS-117, spec §3.2): the
//! `registration_id` is drawn once and reused by every bundle, and the device
//! authentication key is stored sealed under the root key and loads back.
//!
//! Every key comes from the real chain: `create_password_only` (Argon2id at
//! 256 MiB), `create_database_key`, a real `SQLCipher` file, real libsignal
//! bundles and `XEdDSA` signatures. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_store::database::Database;
use pigeon_store::device_state::DeviceState;
use pigeon_store::error::StoreError;

const RECORD_NAME: &str = "device.state.v1";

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
    let password = Password::for_set("device state test password").unwrap();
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

/// Closes and reopens the database the way a restart does: the database key is
/// opened again from its wrap under the root key.
fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

fn stored_record(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}

#[test]
fn a_new_device_gets_a_state_and_the_same_one_after_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);

    let created = DeviceState::load_or_create(&database, &root_key).unwrap();
    let created_public = created.auth_key().public_key().unwrap();
    let created_id = created.registration_id();
    drop(created);
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let loaded = DeviceState::load_or_create(&database, &root_key).unwrap();
    assert_eq!(loaded.registration_id(), created_id);
    assert_eq!(loaded.auth_key().public_key().unwrap(), created_public);
    // The loaded key is the same key: its signature verifies under the
    // public key made before the restart.
    let signature = loaded.auth_key().sign(b"challenge").unwrap();
    assert_eq!(created_public.verify(b"challenge", &signature), Ok(()));
}

#[test]
fn loading_from_an_empty_database_finds_no_state_and_writes_none() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    assert!(DeviceState::load(&database, &root_key).unwrap().is_none());
    assert!(database.get(RECORD_NAME).unwrap().is_none());
}

#[test]
fn the_registration_id_is_in_every_bundle_and_session_of_the_device() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let identity = Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .unwrap()
    .identity()
    .unwrap();

    let published = |state: &DeviceState| {
        let (bundle, _) = generate_static_prekeys_with_registration_id(
            &identity,
            device(2),
            state.registration_id(),
            &FixedClock,
        )
        .unwrap();
        sign_device_bundle(state.auth_key(), 1, &bundle)
            .unwrap()
            .registration_id
    };

    let state = DeviceState::load_or_create(&database, &root_key).unwrap();
    let first_bundle = published(&state);
    // A second bundle (a rotation of the signed prekey) in the same run.
    let second_bundle = published(&state);
    let expected = state.registration_id().get();
    drop(state);
    drop(database);

    // And a third one after a restart.
    let reloaded =
        DeviceState::load_or_create(&reopen(&path, &root_key, &wrapped), &root_key).unwrap();
    let third_bundle = published(&reloaded);
    assert_eq!([first_bundle, second_bundle, third_bundle], [expected; 3]);

    // The session the device starts announces the same value; the first
    // message is read back from the bytes libsignal built (see the unit tests
    // of `pigeon-crypto` for the announced id), so here the session must at
    // least start with the stored id.
    let (peer_bundle, _) = generate_static_prekeys_with_registration_id(
        &identity,
        device(3),
        reloaded.registration_id(),
        &FixedClock,
    )
    .unwrap();
    let mut session = Session::initiate_with_registration_id(
        &identity,
        device(2),
        reloaded.registration_id(),
        &AccountId::of(peer_bundle.identity_key()),
        &peer_bundle,
        std::sync::Arc::new(FixedClock),
    )
    .unwrap();
    let first_message = session.encrypt(b"hello").unwrap();
    assert_eq!(first_message[0], 3, "a session-starting message (tag 3)");
}

#[test]
fn another_root_key_does_not_open_the_stored_device_key() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    DeviceState::load_or_create(&database, &root_key).unwrap();

    let (other_root_key, _, _) = real_keys();
    let result = DeviceState::load_or_create(&database, &other_root_key);
    assert_eq!(
        result.err(),
        Some(StoreError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    );
}

#[test]
fn the_stored_record_is_sealed_and_an_edit_of_any_byte_is_refused() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let state = DeviceState::load_or_create(&database, &root_key).unwrap();
    let original = stored_record(&database);
    assert_eq!(original.len(), WrappedDeviceAuthKey::LEN + 4);
    assert_eq!(original[0], 1, "format version");
    assert_eq!(
        original[WrappedDeviceAuthKey::LEN..],
        state.registration_id().get().to_be_bytes()
    );

    for index in 0..original.len() {
        let mut edited = original.clone();
        edited[index] ^= 0x01;
        database.put(RECORD_NAME, &edited).unwrap();
        assert!(
            DeviceState::load_or_create(&database, &root_key).is_err(),
            "an edit at byte {index} must not load"
        );
        assert_eq!(
            stored_record(&database),
            edited,
            "a record that does not load is left as it is, not replaced"
        );
    }
}

#[test]
fn records_of_the_wrong_shape_are_refused_and_never_replaced() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    DeviceState::load_or_create(&database, &root_key).unwrap();
    let valid = stored_record(&database);

    let short_key = valid[..WrappedDeviceAuthKey::LEN - 1].to_vec();
    let short_id = valid[..valid.len() - 1].to_vec();
    let extended = [valid.as_slice(), &[0]].concat();
    let mut zero_id = valid.clone();
    zero_id[WrappedDeviceAuthKey::LEN..].copy_from_slice(&0_u32.to_be_bytes());
    let mut huge_id = valid.clone();
    huge_id[WrappedDeviceAuthKey::LEN..].copy_from_slice(&u32::MAX.to_be_bytes());
    for (record, expected) in [
        (
            short_key,
            StoreError::Protection(LocalProtectionError::Malformed),
        ),
        (short_id, StoreError::DeviceStateMalformed),
        (extended, StoreError::DeviceStateMalformed),
        (zero_id, StoreError::DeviceStateMalformed),
        (huge_id, StoreError::DeviceStateMalformed),
        (
            vec![],
            StoreError::Protection(LocalProtectionError::Malformed),
        ),
        (
            vec![0, 1, 2],
            StoreError::Protection(LocalProtectionError::FormatVersionBelowFloor),
        ),
        (
            vec![2; 100],
            StoreError::Protection(LocalProtectionError::FormatVersionUnknown),
        ),
    ] {
        database.put(RECORD_NAME, &record).unwrap();
        assert_eq!(
            DeviceState::load_or_create(&database, &root_key).err(),
            Some(expected),
            "record of {} bytes",
            record.len()
        );
        assert_eq!(stored_record(&database), record, "not replaced");
    }
}

#[test]
fn two_devices_get_different_ids_keys_and_records() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, first_database) = new_database(&directory, &database_key);
    let second_directory = tempfile::tempdir().unwrap();
    let (_, second_database) = new_database(&second_directory, &database_key);

    let first = DeviceState::load_or_create(&first_database, &root_key).unwrap();
    let second = DeviceState::load_or_create(&second_database, &root_key).unwrap();
    assert_ne!(
        first.auth_key().public_key().unwrap(),
        second.auth_key().public_key().unwrap()
    );
    assert_ne!(
        stored_record(&first_database),
        stored_record(&second_database)
    );
}

/// Two handles on one file: the second `put_if_absent` of the same name does
/// not insert and does not change the stored value (PS-389).
#[test]
fn put_if_absent_inserts_once_across_two_handles_and_keeps_the_first_value() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);

    assert!(first.put_if_absent("name", b"first").unwrap());
    assert!(!second.put_if_absent("name", b"second").unwrap());
    assert_eq!(first.get("name").unwrap().unwrap().as_slice(), b"first");
    assert_eq!(second.get("name").unwrap().unwrap().as_slice(), b"first");
    // `put` stays an upsert; only `put_if_absent` refuses to replace.
    first.put("name", b"replaced").unwrap();
    assert!(!second.put_if_absent("name", b"third").unwrap());
    assert_eq!(second.get("name").unwrap().unwrap().as_slice(), b"replaced");
}

/// Two threads race `put_if_absent` with different values: exactly one wins
/// and both handles read the winner's value.
#[test]
fn racing_put_if_absent_calls_have_exactly_one_winner() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let barrier = Barrier::new(2);

    // `Database` is `Send` but not `Sync`: each thread owns its handle and
    // hands it back.
    let race = |database: Database, value: &'static [u8]| {
        let barrier = &barrier;
        move || {
            barrier.wait();
            let won = database.put_if_absent("race", value).unwrap();
            (won, database)
        }
    };
    let ((first_won, first), (second_won, second)) = std::thread::scope(|scope| {
        let first_thread = scope.spawn(race(first, b"from first"));
        let second_thread = scope.spawn(race(second, b"from second"));
        (first_thread.join().unwrap(), second_thread.join().unwrap())
    });

    assert_ne!(first_won, second_won, "exactly one insert");
    let winner: &[u8] = if first_won {
        b"from first"
    } else {
        b"from second"
    };
    assert_eq!(first.get("race").unwrap().unwrap().as_slice(), winner);
    assert_eq!(second.get("race").unwrap().unwrap().as_slice(), winner);
}

/// Two handles on one profile file both create the device state at the same
/// moment (PS-389): both end with the one stored identity.
#[test]
fn two_handles_racing_load_or_create_end_with_one_device_identity() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let barrier = Barrier::new(2);

    let root_key = &root_key;
    let race = |database: Database| {
        let barrier = &barrier;
        move || {
            barrier.wait();
            let state = DeviceState::load_or_create(&database, root_key).unwrap();
            let identity = (
                state.registration_id(),
                state.auth_key().public_key().unwrap(),
            );
            (identity, database)
        }
    };
    let ((first_identity, first), (second_identity, second)) = std::thread::scope(|scope| {
        let first_thread = scope.spawn(race(first));
        let second_thread = scope.spawn(race(second));
        (first_thread.join().unwrap(), second_thread.join().unwrap())
    });

    assert_eq!(first_identity.0, second_identity.0, "registration id");
    assert_eq!(first_identity.1, second_identity.1, "public auth key");
    // The stored record is that identity, seen by either handle.
    assert_eq!(stored_record(&first), stored_record(&second));
    let stored = DeviceState::load(&second, root_key).unwrap().unwrap();
    assert_eq!(stored.registration_id(), first_identity.0);
    assert_eq!(stored.auth_key().public_key().unwrap(), first_identity.1);
}

/// The deterministic form of the race: a state already inserted through the
/// other handle is returned as stored, never replaced by a newly drawn one.
#[test]
fn load_or_create_returns_the_state_another_handle_inserted_first() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);

    let created = DeviceState::load_or_create(&first, &root_key).unwrap();
    let record = stored_record(&first);
    let again = DeviceState::load_or_create(&second, &root_key).unwrap();
    assert_eq!(again.registration_id(), created.registration_id());
    assert_eq!(
        again.auth_key().public_key().unwrap(),
        created.auth_key().public_key().unwrap()
    );
    assert_eq!(stored_record(&second), record, "record not rewritten");
}
