// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile's files under the lock it holds (card PS-865,
//! holder decision SL-HOLD865, findings E5 and E6): the discard of a recovery
//! and the deletion by the device close the database and keep the profile lock
//! until the last file went; every locator goes; the lock sidecar stays.
//!
//! Real profiles, real Argon2id and real files in a temporary directory.

use std::cell::RefCell;

use pigeon_platform::profile_lock::{LockError, ProfileLock};

use super::*;
use crate::recovery::discard::discard_through;

/// A new profile at `<directory>/profile.db`, with the stray locators of a T0
/// and a T1 kind beside it, as a crashed kind change could leave them.
fn profile_with_stray_locators(directory: &tempfile::TempDir) -> (PathBuf, Profile) {
    let path = database_path(directory);
    let profile = {
        let _slot = exclusive_memory_lock();
        Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap()
    };
    for kind in ["01", "10"] {
        std::fs::write(
            sibling(&path, &format!(".locator-{kind}")),
            b"left by a crash",
        )
        .unwrap();
    }
    (path, profile)
}

/// `<db><suffix>`, named here because the store hands out the path of no key
/// file (card PS-865, finding E3).
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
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

impl FileSystem for SecondOpener {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// Finding E5: from the first removal to the last, no second lock of the
/// database can be taken, so no other process opens or creates the profile in
/// between; afterwards the lock is free again.
#[test]
fn the_removal_holds_the_profile_lock_until_the_last_file_went() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener::on(&path);

    profile.remove_files(&opener).unwrap();

    let attempts = opener.refused.into_inner();
    assert_eq!(
        attempts.len(),
        10,
        "four database files, the key file, five locators"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    drop(ProfileLock::acquire(&path).unwrap());
}

/// Findings E5 and E6 for the discard of a recovery: the same lock held, and
/// every file but the lock sidecar gone, the locators of every kind included.
#[test]
fn a_discarded_profile_is_removed_under_its_own_lock_and_leaves_only_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener::on(&path);

    discard_through(profile, &opener);

    let attempts = opener.refused.into_inner();
    assert_eq!(attempts.len(), 10);
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    assert!(sibling(&path, ".lock").exists(), "the lock sidecar stays");
}

/// Review SL-PS804 L3 at the level of the profile: a database file that cannot
/// be removed keeps the key file and the locators, so the profile still opens.
#[test]
fn a_database_file_that_cannot_be_removed_keeps_the_key_file_and_the_locators() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener {
        fails: Some(TargetRole::Database),
        ..SecondOpener::on(&path)
    };

    let result = profile.remove_files(&opener);

    assert!(matches!(
        result,
        Err(ProfileError::Store(StoreError::Io(io::ErrorKind::Other)))
    ));
    assert!(sibling(&path, ".rootkey").exists());
    assert!(sibling(&path, ".locator-01").exists());
    assert!(sibling(&path, ".locator-10").exists());
}

/// A handle that holds no lock (the play of a second process, card PS-730)
/// removes nothing, even once the handle that held the lock is gone: it does
/// not take the lock anew, which would open the gap of finding E5.
#[test]
fn a_handle_without_the_lock_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        let _slot = exclusive_memory_lock();
        Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes())).unwrap()
    };
    drop(first);
    let before = file_names(directory.path());

    let result = second.remove_files(&PlatformFiles);

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(file_names(directory.path()), before);
}
