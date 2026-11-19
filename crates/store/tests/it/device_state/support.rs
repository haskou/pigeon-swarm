// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the device state tests share: the real profile database, the fixed clock and the stored record reader.

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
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
use pigeon_store::database::Database;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const RECORD_NAME: &str = "device.state.v1";

pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

pub(crate) struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

/// A real root key, its wrapped database key and the database key itself.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    let password = Password::for_set("device state test password").unwrap();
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
    let (database_key, wrapped) = create_database_key(&root_key).unwrap();
    (root_key, database_key, wrapped)
}

pub(crate) fn new_database(
    directory: &tempfile::TempDir,
    key: &DatabaseKey,
) -> (PathBuf, Database) {
    let path = directory.path().join("profile.db");
    let database = Database::create(&path, key).unwrap();
    (path, database)
}

/// Closes and reopens the database the way a restart does: the database key is
/// opened again from its wrap under the root key.
pub(crate) fn reopen(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

pub(crate) fn stored_record(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}
