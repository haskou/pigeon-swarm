// SPDX-License-Identifier: AGPL-3.0-only
//! The scaffolding the integration tests of the key protection share: a real
//! profile on a temporary directory (real key files, real keys, the real
//! `SQLCipher` database) over a T1 store double that keeps its items in memory.

#![allow(dead_code, reason = "each test module uses a part of the scaffolding")]

pub mod log;

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use pigeon_crypto::{device::DeviceId, mothers, registration_id::RegistrationId, seed::Seed};
use pigeon_key_protection::test_support::StoreCall;
use pigeon_key_protection::{
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
    open::{Creation, OpenIntent, Opened, unlock_or_create},
    test_support::{CountingKeyStore, Script, TestPorts},
};
use pigeon_platform::{
    key_files::AttemptList,
    keystore::{Availability, FactorSourceError, TemporaryReason},
};
use pigeon_store::{
    database::Database,
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

/// The password of every profile of these tests.
pub const PASSWORD: &str = "a good password for a profile";

/// The name of the record that stands for the device id in a new profile.
pub const DEVICE_ID_RECORD: &str = "device_id";

/// The tier a profile is created at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// The store answers: the selection gives T1.
    OsKeychain,
    /// The store does not exist here: the selection gives T2.
    PasswordOnly,
}

impl Tier {
    pub const ALL: [Self; 2] = [Self::OsKeychain, Self::PasswordOnly];

    pub fn store(self) -> CountingKeyStore {
        CountingKeyStore::new(match self {
            Self::OsKeychain => Script::present(),
            Self::PasswordOnly => Script::answering(Availability::Absent),
        })
    }
}

/// A profile as its creation leaves it, with everything a test reads.
pub struct Profile {
    pub directory: tempfile::TempDir,
    pub path: PathBuf,
    pub store: CountingKeyStore,
    pub ports: TestPorts,
    pub lock: HeldLock,
    pub opened: Opened,
}

impl Profile {
    /// The key files of the profile, at the cost of its ports.
    pub fn files(&self) -> KeyFiles<'static> {
        key_files(&self.path, &self.ports)
    }

    pub fn database(&self) -> &Database {
        &self.opened.database
    }

    /// Whether the file `<database><suffix>` is at the path.
    pub fn has(&self, suffix: &str) -> bool {
        let mut name = self.path.clone().into_os_string();
        name.push(suffix);
        std::path::Path::new(&name).exists()
    }
}

pub fn key_files(path: &std::path::Path, ports: &TestPorts) -> KeyFiles<'static> {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, ports.ports().kdf_cost).unwrap()
}

pub fn seed() -> Seed {
    mothers::seed_a().unwrap()
}

pub fn another_seed() -> Seed {
    mothers::seed_b().unwrap()
}

pub fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

pub fn registration(id: u32) -> RegistrationId {
    RegistrationId::new(id).unwrap()
}

/// A new profile at `tier`, created through the open under the lock of its path.
pub fn create(tier: Tier) -> Profile {
    create_in(tier, tempfile::tempdir().unwrap())
}

/// A new profile at `tier` in `directory`.
pub fn create_in(tier: Tier, directory: tempfile::TempDir) -> Profile {
    let path = directory.path().join("profile.db");
    let store = tier.store();
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = HeldLock::take(&path).unwrap();
    let opened = create_at(&path, &mut lock, &ports, &seed(), PASSWORD).unwrap();
    Profile {
        directory,
        path,
        store,
        ports,
        lock,
        opened,
    }
}

/// The creation of a profile at `path` for `seed`, under `lock`.
pub fn create_at(
    path: &std::path::Path,
    lock: &mut dyn FileLock,
    ports: &TestPorts,
    seed: &Seed,
    password: &str,
) -> Result<Opened, KeyProtectionError> {
    let records = |database: &Database, key: &pigeon_key_protection::handle::RootKeyHandle| {
        database.put(DEVICE_ID_RECORD, &[1])?;
        key.bind_with_seed(database, seed)
    };
    unlock_or_create(
        &key_files(path, ports),
        lock,
        path,
        password,
        OpenIntent::CreateNew,
        Some(&Creation {
            seed,
            records: &records,
        }),
        &ports.ports(),
    )
}

/// The open of an existing profile at `path` with `intent` and `password`.
pub fn open_at(
    path: &std::path::Path,
    lock: &mut dyn FileLock,
    ports: &TestPorts,
    intent: OpenIntent,
    password: &str,
) -> Result<Opened, KeyProtectionError> {
    unlock_or_create(
        &key_files(path, ports),
        lock,
        path,
        password,
        intent,
        None,
        &ports.ports(),
    )
}

/// The suffix of the key file beside the database (ADR 0008 section 2.10).
pub const KEY_FILE: &str = ".rootkey";
/// The suffix of the T1 locator, `<db>.locator-10`.
pub const T1_LOCATOR: &str = ".locator-10";
/// The suffix of the T1 attempt list.
pub const ATTEMPT_LIST: &str = ".t1-attempts";

/// The answer of a store that is locked now.
pub const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

/// `<database><suffix>`.
pub fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.to_path_buf().into_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// The names the attempt list at `path` holds, or `None` without a list.
pub fn listed(path: &Path) -> Option<Vec<Vec<u8>>> {
    let bytes = match std::fs::read(sibling(path, ATTEMPT_LIST)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => panic!("the attempt list cannot be read: {error}"),
    };
    Some(
        AttemptList::decode(&bytes)
            .unwrap()
            .entries()
            .iter()
            .map(|entry| entry.name().bytes().to_vec())
            .collect(),
    )
}

/// Every file of `directory` with its bytes, to show that a refusal changed none.
pub fn files_of(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap_or_default(),
            )
        })
        .collect()
}

/// The name of the one item `store` was asked to create.
pub fn created_name(store: &CountingKeyStore) -> Vec<u8> {
    let names: Vec<Vec<u8>> = store
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            StoreCall::Create(name) => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(names.len(), 1, "one create was asked");
    names[0].clone()
}

pub fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

pub fn is_create(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Create(_))
}

pub fn is_available(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Available)
}

pub fn is_read_back(call: &StoreCall) -> bool {
    matches!(call, StoreCall::RawOutput(_))
}

/// The creation of a profile at `path` over `files`, under a lock of its own.
pub fn create_over(
    path: &Path,
    store: &CountingKeyStore,
    files: &dyn FileSystem,
) -> Result<Opened, KeyProtectionError> {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let seed = seed();
    let mut lock = HeldLock::take(path)?;
    let records = |database: &Database, key: &pigeon_key_protection::handle::RootKeyHandle| {
        database.put(DEVICE_ID_RECORD, &[1])?;
        key.bind_with_seed(database, &seed)
    };
    unlock_or_create(
        &KeyFiles::with_kdf_cost(path, files, ports.ports().kdf_cost).unwrap(),
        &mut lock,
        path,
        PASSWORD,
        OpenIntent::CreateNew,
        Some(&Creation {
            seed: &seed,
            records: &records,
        }),
        &ports.ports(),
    )
}

/// An open of the existing profile at `path` over `store`, under a lock of its
/// own: the one open a test makes after the profile it made was dropped.
pub fn reopen(path: &Path, store: &CountingKeyStore) -> Result<Opened, KeyProtectionError> {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = HeldLock::take(path)?;
    open_at(path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD)
}

/// As [`reopen`] under the lock `lock`, which a test may take or share.
pub fn reopen_with(
    path: &Path,
    store: &CountingKeyStore,
    mut lock: impl FileLock,
) -> Result<Opened, KeyProtectionError> {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    open_at(path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD)
}

/// A creation of a profile at `path` over `store`, which a T2 selection answers.
pub fn reopen_or_create(path: &Path, store: &CountingKeyStore) -> Opened {
    create_over(path, store, &PlatformFiles).unwrap()
}

/// An open of the existing profile at `path` that runs the last step of an open
/// too, under `lock`: what the dependent does after the unlock.
pub fn open_and_clean_up(
    path: &Path,
    store: &CountingKeyStore,
    mut lock: impl FileLock,
) -> Result<Opened, KeyProtectionError> {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let opened = open_at(path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD)?;
    pigeon_key_protection::open::clean_up_after_open(
        &key_files(path, &ports),
        &mut lock,
        opened.token,
        &ports.ports(),
    );
    Ok(opened)
}
