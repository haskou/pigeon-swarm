// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the `sdk` tests: a root key from the real
//! password-only unlock chain (Argon2id at its production cost), a real
//! `SQLCipher` database file per device and `DeviceState::load_or_create` on
//! it. No doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    fs::{File, OpenOptions},
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{
        MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate,
        create_password_only,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key},
    },
    password::Password,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_sdk::DeviceState;
use pigeon_store::database::Database;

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

/// The profile root key, derived once per test process: every test device
/// has its own database, but they share one unlock.
fn root_key() -> &'static RootKey {
    static ROOT_KEY: OnceLock<RootKey> = OnceLock::new();
    ROOT_KEY.get_or_init(|| {
        let _lock = exclusive_memory_lock();
        let password = Password::for_set("sdk test device password").unwrap();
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
        create_password_only(&password, &environment).unwrap().0
    })
}

/// One device's profile on disk: its database file and the means to reopen it.
pub struct TestProfile {
    directory: tempfile::TempDir,
    wrapped_database_key: WrappedDatabaseKey,
}

impl TestProfile {
    /// Creates a new profile with an empty database.
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (database_key, wrapped_database_key) = create_database_key(root_key()).unwrap();
        Database::create(&Self::path_in(&directory), &database_key).unwrap();
        Self {
            directory,
            wrapped_database_key,
        }
    }

    fn path_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    /// Opens the database again, the way a restart does.
    pub fn open_database(&self) -> Database {
        let key: DatabaseKey = open_database_key(root_key(), &self.wrapped_database_key).unwrap();
        Database::open(&Self::path_in(&self.directory), &key).unwrap()
    }

    /// The device state of this profile: created on first use, loaded after.
    pub fn device_state(&self) -> DeviceState {
        DeviceState::load_or_create(&self.open_database(), root_key()).unwrap()
    }
}
