// SPDX-License-Identifier: AGPL-3.0-only
//! The memory policy of the intents of an open (ADR 0002 section 2.4.1 rules a
//! to d): only the intent of a Try anyway derives the root key on a memory
//! reading that the check refuses, for that one open; every other intent, and
//! the next open, checks the reading.

use std::path::{Path, PathBuf};

use pigeon_crypto::{error::LocalProtectionError, kdf::KdfError, mothers};
use pigeon_platform::memory::MemInfo;
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
    key_files::{KeyFiles, PlatformFiles},
};

use super::{Creation, OpenIntent, Opened, unlock_or_create};
use crate::{
    error::KeyProtectionError, handle::RootKeyHandle, held_lock::HeldLock, test_support::TestPorts,
};

const PASSWORD: &str = "a password for the memory policy";
const MIB: u64 = 1024 * 1024;

/// A machine whose free memory is below what the check asks for at the test
/// cost (the matrix plus 256 MiB of headroom).
fn low_memory() -> TestPorts {
    TestPorts::default().with_memory(Box::new(mothers::doubles::FixedMemory(MemInfo {
        available: 100 * MIB,
        total: 8 * 1024 * MIB,
    })))
}

fn open_at(
    path: &Path,
    ports: &TestPorts,
    intent: OpenIntent,
) -> Result<Opened, KeyProtectionError> {
    let files = KeyFiles::with_kdf_cost(path, &PlatformFiles, ports.ports().kdf_cost).unwrap();
    let mut lock = HeldLock::take(path).unwrap();
    unlock_or_create(
        &files,
        &mut lock,
        path,
        PASSWORD,
        intent,
        None,
        &ports.ports(),
    )
}

/// A password-only profile, made on a machine whose memory reading is unknown.
fn a_profile(directory: &tempfile::TempDir) -> PathBuf {
    let path = directory.path().join("profile.db");
    let ports = TestPorts::default();
    let seed = mothers::seed_a().unwrap();
    let records = |database: &Database, key: &RootKeyHandle| key.bind_with_seed(database, &seed);
    let files = KeyFiles::with_kdf_cost(&path, &PlatformFiles, ports.ports().kdf_cost).unwrap();
    let mut lock = HeldLock::take(&path).unwrap();
    unlock_or_create(
        &files,
        &mut lock,
        &path,
        PASSWORD,
        OpenIntent::CreateNew,
        Some(&Creation {
            seed: &seed,
            records: &records,
        }),
        &ports.ports(),
    )
    .unwrap();
    path
}

fn is_refused_for_memory(result: &Result<Opened, KeyProtectionError>) -> bool {
    matches!(
        result,
        Err(KeyProtectionError::Protection(LocalProtectionError::Kdf(
            KdfError::NotEnoughMemory { .. }
        )))
    )
}

#[test]
fn only_the_try_anyway_intent_derives_on_a_reading_the_check_refuses_and_only_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = a_profile(&directory);
    let ports = low_memory();

    let checked = open_at(&path, &ports, OpenIntent::OpenExisting);
    let open_or_create = open_at(&path, &ports, OpenIntent::OpenOrCreate);
    let trying_anyway = open_at(&path, &ports, OpenIntent::OpenExistingTryingAnyway);
    let ok = trying_anyway.is_ok();
    drop(trying_anyway);
    let next = open_at(&path, &ports, OpenIntent::OpenExisting);

    assert!(
        is_refused_for_memory(&checked),
        "plain open: {:?}",
        checked.err()
    );
    assert!(
        is_refused_for_memory(&open_or_create),
        "open or create: {:?}",
        open_or_create.err()
    );
    assert!(ok, "the try anyway open derives the root key");
    assert!(
        is_refused_for_memory(&next),
        "the next open: {:?}",
        next.err()
    );
}

/// The open of a Try anyway with a seed at hand: `refused` by an incomplete
/// creation or by no profile, with the files as they were.
fn trying_anyway_with_a_seed(path: &Path) -> Result<Opened, KeyProtectionError> {
    let ports = TestPorts::default();
    let seed = mothers::seed_a().unwrap();
    let records = |database: &Database, key: &RootKeyHandle| key.bind_with_seed(database, &seed);
    let files = KeyFiles::with_kdf_cost(path, &PlatformFiles, ports.ports().kdf_cost).unwrap();
    let mut lock = HeldLock::take(path).unwrap();
    unlock_or_create(
        &files,
        &mut lock,
        path,
        PASSWORD,
        OpenIntent::OpenExistingTryingAnyway,
        Some(&Creation {
            seed: &seed,
            records: &records,
        }),
        &ports.ports(),
    )
}

/// The names in `directory` but the lock sidecar, which every lock leaves.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_none_or(|extension| extension != "lock"))
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_try_anyway_intent_never_creates_a_profile_even_with_a_seed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");

    let refused = trying_anyway_with_a_seed(&path);

    assert!(matches!(
        refused,
        Err(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        )))
    ));
    assert_eq!(names_in(directory.path()), Vec::<String>::new());
}

#[test]
fn the_try_anyway_intent_refuses_an_incomplete_creation_and_clears_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = a_profile(&directory);
    std::fs::remove_file(&path).unwrap();
    let mut staging = path.clone().into_os_string();
    staging.push(".creating");
    std::fs::write(&staging, b"the staging database").unwrap();
    let before = names_in(directory.path());

    let refused = trying_anyway_with_a_seed(&path);

    assert!(matches!(
        refused,
        Err(KeyProtectionError::IncompleteCreation)
    ));
    assert_eq!(names_in(directory.path()), before);
}
