// SPDX-License-Identifier: AGPL-3.0-only
//! The clearing of an incomplete creation and the clean-up of the attempt list:
//! only listed attempts and the files of the creation go, a profile never does.

use std::path::{Path, PathBuf};

use pigeon_crypto::mothers;
use pigeon_platform::{keystore::Availability, profile_lock::ProfileLock};
use pigeon_store::{
    database::Database,
    key_files::{IncompleteCreation, KeyFiles, PlatformFiles},
};

use super::{Clearing, clear_a_leftover_key_file, clear_incomplete_creation, find_a_leftover};
use crate::{
    handle::RootKeyHandle,
    held_lock::HeldLock,
    open::{Creation, OpenIntent, unlock_or_create},
    test_support::{CountingKeyStore, Script, StoreCall, TestPorts},
};

const PASSWORD: &str = "a good password for a profile";
const KEY_FILE: &str = ".rootkey";
const T1_LOCATOR: &str = ".locator-10";
const STAGING: &str = ".creating";

/// The tier a profile is created at: the store answers (T1) or does not exist
/// here (T2).
#[derive(Debug, Clone, Copy)]
enum Tier {
    OsKeychain,
    PasswordOnly,
}

impl Tier {
    const ALL: [Self; 2] = [Self::OsKeychain, Self::PasswordOnly];

    fn store(self) -> CountingKeyStore {
        CountingKeyStore::new(match self {
            Self::OsKeychain => Script::present(),
            Self::PasswordOnly => Script::answering(Availability::Absent),
        })
    }
}

/// `<database><suffix>`.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.to_path_buf().into_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn key_files(path: &Path, ports: &TestPorts) -> KeyFiles<'static> {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, ports.ports().kdf_cost).unwrap()
}

/// A new profile at `tier` in a directory of its own: its files stay, the
/// lock and the open handles are released.
fn create(tier: Tier) -> (tempfile::TempDir, PathBuf, CountingKeyStore, TestPorts) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = tier.store();
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let seed = mothers::seed_a().unwrap();
    let records = |database: &Database, key: &RootKeyHandle| key.bind_with_seed(database, &seed);
    let mut lock = HeldLock::take(&path).unwrap();
    let opened = unlock_or_create(
        &key_files(&path, &ports),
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
    drop((opened, lock));
    (directory, path, store, ports)
}

/// The files of a creation that did not finish: the key file and the locator of
/// a profile beside the staging database of its creation, with no database.
fn leave_an_incomplete_creation(
    tier: Tier,
) -> (tempfile::TempDir, PathBuf, CountingKeyStore, TestPorts) {
    let (directory, path, store, ports) = create(tier);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(sibling(&path, STAGING), b"the staging database").unwrap();
    (directory, path, store, ports)
}

fn removals(store: &CountingKeyStore) -> usize {
    store.count(|call| matches!(call, StoreCall::Remove(_)))
}

#[test]
fn an_incomplete_creation_is_found_and_cleared_with_its_key_file_locator_and_staging_file() {
    for tier in Tier::ALL {
        let (_directory, path, store, ports) = leave_an_incomplete_creation(tier);
        let files = key_files(&path, &ports);
        let mut lock = ProfileLock::acquire(&path).unwrap();
        assert_eq!(
            find_a_leftover(&files).unwrap(),
            Some(IncompleteCreation::KeyFileBesideItsStaging),
            "{tier:?}"
        );

        let cleared = clear_incomplete_creation(&files, &mut lock, &ports.ports()).unwrap();

        assert_eq!(cleared, Clearing::Cleared, "{tier:?}");
        for suffix in [KEY_FILE, T1_LOCATOR, STAGING] {
            assert!(!sibling(&path, suffix).exists(), "{tier:?}: {suffix}");
        }
        match tier {
            Tier::OsKeychain => {
                assert_eq!(removals(&store), 1, "exactly the item the locator named");
                assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
            }
            Tier::PasswordOnly => assert_eq!(removals(&store), 0, "a T2 file names no item"),
        }
    }
}

#[test]
fn a_profile_at_the_path_is_never_cleared() {
    for tier in Tier::ALL {
        let (directory, path, _store, ports) = create(tier);
        let before = std::fs::read_dir(directory.path()).unwrap().count();
        let files = key_files(&path, &ports);
        let mut other = ProfileLock::acquire(&path.with_extension("other")).unwrap();

        assert_eq!(find_a_leftover(&files).unwrap(), None, "{tier:?}");
        let cleared = clear_a_leftover_key_file(&files, &mut other, &ports.ports());

        assert_eq!(cleared.unwrap(), Clearing::ProfileThere, "{tier:?}");
        let after = std::fs::read_dir(directory.path())
            .unwrap()
            .filter(|entry| {
                !entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains("other")
            })
            .count();
        assert_eq!(after, before, "{tier:?}");
    }
}

#[test]
fn a_staging_file_without_a_key_file_is_cleared_without_a_clean_up_call() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    std::fs::write(sibling(&path, STAGING), b"the staging database").unwrap();
    let ports = TestPorts::default();
    let files = key_files(&path, &ports);
    let mut lock = ProfileLock::acquire(&path).unwrap();

    assert_eq!(
        find_a_leftover(&files).unwrap(),
        Some(IncompleteCreation::WithoutKeyFile)
    );
    let cleared = clear_a_leftover_key_file(&files, &mut lock, &ports.ports()).unwrap();

    assert_eq!(cleared, Clearing::Cleared);
}
