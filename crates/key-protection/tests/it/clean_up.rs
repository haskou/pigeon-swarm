// SPDX-License-Identifier: AGPL-3.0-only
//! The clearing of an incomplete creation and the clean-up of the attempt list:
//! only listed attempts and the files of the creation go, a profile never does.

use pigeon_key_protection::{
    clean_up::{Clearing, clear_a_leftover_key_file, clear_incomplete_creation, find_a_leftover},
    test_support::CountingKeyStore,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::IncompleteCreation;

use crate::support::{self, KEY_FILE, T1_LOCATOR, Tier, files_of, is_remove, key_files, sibling};

/// The files of a creation that did not finish: the key file and the locator of a
/// profile beside the staging database of its creation, with no database.
fn leave_an_incomplete_creation(
    tier: Tier,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    CountingKeyStore,
    pigeon_key_protection::test_support::TestPorts,
) {
    let profile = support::create(tier);
    let support::Profile {
        directory,
        path,
        store,
        ports,
        opened,
        lock,
    } = profile;
    drop((opened, lock));
    std::fs::remove_file(&path).unwrap();
    std::fs::write(sibling(&path, ".creating"), b"the staging database").unwrap();
    (directory, path, store, ports)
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
        for suffix in [KEY_FILE, T1_LOCATOR, ".creating"] {
            assert!(!sibling(&path, suffix).exists(), "{tier:?}: {suffix}");
        }
        let removed: Vec<_> = store.calls().into_iter().filter(is_remove).collect();
        match tier {
            Tier::OsKeychain => {
                assert_eq!(removed.len(), 1, "exactly the item the locator named");
                assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
            }
            Tier::PasswordOnly => assert_eq!(removed.len(), 0, "a T2 file names no item"),
        }
    }
}

#[test]
fn a_profile_at_the_path_is_never_cleared() {
    for tier in Tier::ALL {
        let profile = support::create(tier);
        let before = files_of(profile.directory.path());
        let files = profile.files();
        let mut other = ProfileLock::acquire(&profile.path.with_extension("other")).unwrap();

        assert_eq!(find_a_leftover(&files).unwrap(), None, "{tier:?}");
        let cleared = clear_a_leftover_key_file(&files, &mut other, &profile.ports.ports());

        assert_eq!(cleared.unwrap(), Clearing::ProfileThere, "{tier:?}");
        let after = files_of(profile.directory.path());
        assert_eq!(
            after
                .iter()
                .filter(|(name, _)| !name.contains("other"))
                .count(),
            before.len(),
            "{tier:?}"
        );
    }
}

#[test]
fn a_staging_file_without_a_key_file_is_cleared_without_a_clean_up_call() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    std::fs::write(sibling(&path, ".creating"), b"the staging database").unwrap();
    let ports = pigeon_key_protection::test_support::TestPorts::default();
    let files = key_files(&path, &ports);
    let mut lock = ProfileLock::acquire(&path).unwrap();

    assert_eq!(
        find_a_leftover(&files).unwrap(),
        Some(IncompleteCreation::WithoutKeyFile)
    );
    let cleared = clear_a_leftover_key_file(&files, &mut lock, &ports.ports()).unwrap();

    assert_eq!(cleared, Clearing::Cleared);
}
