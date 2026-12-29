// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile's files under the lock it holds: the discard of a recovery
//! and the deletion by the device close the database and keep the profile lock
//! until the last file went; every locator goes; the lock sidecar stays. The T1 item goes too, through
//! the `os-keychain` source the removal is given, and a discard that kept it
//! warns by its class only.
//!
//! Real profiles, real Argon2id and real files in a temporary directory; the
//! credential store is a scripted source, never the real bus.

use crate::profile::{
    environment::ProfileEnvironment,
    test_environment::{CountingKeyStore, Script},
};
use pigeon_test_support::files;
use std::cell::RefCell;

use pigeon_key_protection::t1_store::T1Store;
use pigeon_platform::{
    keystore::{Availability, FactorSourceError, TemporaryReason},
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::key_files::ProfileRemoved;

use crate::error::StoreCause;

use super::*;
use crate::recovery::discard::discard_through;
use crate::test_files::sibling;

/// The name of the T1 item of these tests: printable text, so a warning that
/// showed it would be caught as text.
const T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// An in-memory `os-keychain` store where the item is there and goes on removal.
fn a_present_store() -> CountingKeyStore {
    CountingKeyStore::new(Script::present())
}

/// A new profile at `<directory>/profile.db`, with the stray locator of a T0
/// kind and a canonical locator of the T1 kind naming [`T1_NAME`] beside it, as
/// a crashed kind change could leave them (so the T1 locator is planted after
/// the open).
fn profile_with_stray_locators(directory: &tempfile::TempDir) -> (PathBuf, Profile) {
    let path = database_path(directory);
    let profile = { Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap() };
    files::write(sibling(&path, ".locator-02"), b"left by a crash").unwrap();
    files::write(
        sibling(&path, ".locator-10"),
        [&[1, 0x10][..], T1_NAME].concat(),
    )
    .unwrap();
    (path, profile)
}

/// The real file system that, at every removal, tries to take the lock of
/// `database` the way a second process would and records whether the lock was
/// held, and fails the removal of the file whose role is `fails`.
struct SecondOpener {
    database: PathBuf,
    fails: Option<TargetRole>,
    refused: RefCell<Vec<bool>>,
}

impl SecondOpener {
    fn on(database: &Path) -> Self {
        Self {
            database: database.to_path_buf(),
            fails: None,
            refused: RefCell::new(Vec::new()),
        }
    }
}

impl FileOverrides for SecondOpener {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        let second = ProfileLock::acquire(&self.database);
        self.refused
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
        drop(second);
        if self.fails == Some(target.role()) {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }
}

/// From the first removal to the last, no second lock of the
/// database can be taken, so no other process opens or creates the profile in
/// between; afterwards the lock is free again.
#[test]
fn the_removal_holds_the_profile_lock_until_the_last_file_went() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = Forwarding(SecondOpener::on(&path));

    let removed = profile.remove_files(&opener, &T1Store::for_a_test(Box::new(a_present_store())));

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    let attempts = opener.0.refused.into_inner();
    assert_eq!(
        attempts.len(),
        11,
        "four database files, the key file, the mark of the chip, five locators"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    drop(ProfileLock::acquire(&path).unwrap());
}

/// The removal of a never-signed profile holds the lock it was opened with: it is held when the
/// call starts, at every read and every removal of a file, and free after the last one.
#[test]
fn the_lock_is_held_from_the_check_to_the_last_removal() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    assert!(
        matches!(ProfileLock::acquire(&path), Err(LockError::AlreadyHeld)),
        "held before the check"
    );
    let opener = Forwarding(SecondOpener::on(&path));

    let removed = profile
        .remove_never_signed_through(&opener, &T1Store::for_a_test(Box::new(a_present_store())));

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    let attempts = opener.0.refused.into_inner();
    assert_eq!(
        attempts.len(),
        11,
        "four database files, the key file, the mark of the chip, five locators"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    drop(ProfileLock::acquire(&path).unwrap());
}

/// The removal of a never-signed profile never takes a lock of its own: a handle that holds none
/// removes nothing, also when the lock is free. An entry that closed the profile and took the
/// lock again would remove the files here.
#[test]
fn a_never_signed_profile_without_the_lock_is_not_removed() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        Profile::sharing_the_file(|| {
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
        })
        .unwrap()
    };
    drop(first);
    let before = files_of(directory.path());

    let result = second.remove_never_signed_through(
        &PlatformFiles,
        &T1Store::for_a_test(Box::new(a_present_store())),
    );

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(files_of(directory.path()), before);
}

/// The discard of a recovery holds the same lock to the last removal, and leaves
/// no file but the lock sidecar: the locators of every kind go too.
#[test]
fn a_discarded_profile_is_removed_under_its_own_lock_and_leaves_only_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = Forwarding(SecondOpener::on(&path));
    let source = a_present_store();

    discard_through(
        profile,
        &opener,
        &T1Store::for_a_test(Box::new(source.clone())),
    );

    assert!(
        !source.calls().is_empty(),
        "the T1 item is removed through the source"
    );
    let attempts = opener.0.refused.into_inner();
    assert_eq!(attempts.len(), 11);
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    assert!(sibling(&path, ".lock").exists(), "the lock sidecar stays");
}

/// A database file that cannot
/// be removed keeps the key file and the locators, so the profile still opens.
#[test]
fn a_database_file_that_cannot_be_removed_keeps_the_key_file_and_the_locators() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = Forwarding(SecondOpener {
        fails: Some(TargetRole::Database),
        ..SecondOpener::on(&path)
    });

    let result = profile.remove_files(&opener, &T1Store::for_a_test(Box::new(a_present_store())));

    assert!(matches!(
        result,
        Err(ProfileError::Store(StoreCause(StoreError::Io(
            io::ErrorKind::Other
        ))))
    ));
    assert!(sibling(&path, ".rootkey").exists());
    assert!(sibling(&path, ".locator-02").exists());
    assert!(sibling(&path, ".locator-10").exists());
}

/// A handle that holds no lock (the play of a second process) removes nothing,
/// even once the handle that held the lock is gone: it does not take the lock
/// anew, which would leave a gap where another process opens the profile.
#[test]
fn a_handle_without_the_lock_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        Profile::sharing_the_file(|| {
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
        })
        .unwrap()
    };
    drop(first);
    let before = file_names(directory.path());

    let source = a_present_store();

    let result = second.remove_files(
        &PlatformFiles,
        &T1Store::for_a_test(Box::new(source.clone())),
    );

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(file_names(directory.path()), before);
}

/// A handle that holds no lock asks the T1 source nothing, not
/// even its kind, and the canonical T1 locator stays.
#[test]
fn a_handle_without_a_lock_asks_the_source_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        Profile::sharing_the_file(|| {
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
        })
        .unwrap()
    };
    drop(first);
    let source = a_present_store();

    let result = second.remove_files(
        &PlatformFiles,
        &T1Store::for_a_test(Box::new(source.clone())),
    );

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(source.calls(), Vec::new());
    assert_eq!(
        std::fs::read(sibling(&path, ".locator-10")).unwrap(),
        [&[1, 0x10][..], T1_NAME].concat()
    );
}

/// A discard whose T1 item stays (the store could not remove
/// it) warns once, by the constant class only: no name, no path, no password.
#[test]
fn a_discard_whose_item_stays_warns_the_class_only() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let source = CountingKeyStore::new(Script {
        removals: vec![Err(FactorSourceError::Temporary(
            TemporaryReason::StoreLocked,
        ))],
        ..Script::answering(Availability::Absent)
    });

    let capture = Capture::install();
    discard_through(
        profile,
        &PlatformFiles,
        &T1Store::for_a_test(Box::new(source.clone())),
    );

    assert!(!path.exists(), "the database is gone");
    assert!(
        sibling(&path, ".t1-attempts").exists(),
        "the name stays listed"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(
        warnings[0].contains("key store item is kept"),
        "{warnings:?}"
    );
    assert!(!warnings[0].contains('/'), "no path: {warnings:?}");
    capture.assert_prints_none_of(&profile_secrets());
    capture.assert_prints_none_of(&item_name_watch(T1_NAME));
}
