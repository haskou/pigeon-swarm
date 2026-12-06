// SPDX-License-Identifier: AGPL-3.0-only
//! The store opens the database of a profile at the canonical path its lock
//! was taken for, never at a spelling the caller passes.
//!
//! The lock judged the directory of the canonical path (owner, write bits and,
//! on macOS, access control entries of it and of every directory above it), so
//! only root or the user can change what that path names. A spelling through a
//! link is resolved again by `SQLite` when it opens the file: a link that
//! another user can change between the lock and the open would hand `SQLite`
//! a database (and the journal beside it) in a directory nobody judged.

use super::support::{database_key, symlink};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::Database;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

/// The link of the spelling is pointed elsewhere after the lock was taken: the
/// spelling now names no database (the control), the open through the key
/// files still opens the one in the judged directory.
#[test]
fn the_database_is_opened_where_the_lock_was_taken_not_where_the_spelling_points_now() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let real = root.join("real");
    let elsewhere = root.join("elsewhere");
    crate::test_files::create_dir(&real).unwrap();
    crate::test_files::create_dir(&elsewhere).unwrap();
    let link = root.join("link");
    if !symlink(real.to_str().unwrap(), &link) {
        return;
    }
    let spelled = link.join("profile.db");
    let mut lock = ProfileLock::acquire(&spelled).unwrap();
    let files = KeyFiles::new(&spelled, &PlatformFiles).unwrap();
    drop(Database::create(&real.join("profile.db"), &database_key()).unwrap());

    crate::test_files::remove_file(&link).unwrap();
    assert!(symlink(elsewhere.to_str().unwrap(), &link));
    assert_eq!(
        Database::open(&spelled, &database_key()).err(),
        Some(StoreError::StorageMissingOrPresent),
        "control: the spelling names no database now"
    );

    files
        .open_database(&mut lock, &database_key())
        .expect("the database of the judged directory");
}

/// The lock of another database opens nothing.
#[test]
fn opening_the_database_with_the_lock_of_another_database_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let one = directory.path().join("one.db");
    let two = directory.path().join("two.db");
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    drop(Database::create(&two, &database_key()).unwrap());

    let refused = KeyFiles::new(&two, &PlatformFiles)
        .unwrap()
        .open_database(&mut lock_of_one, &database_key());

    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
}

/// The profile directory is renamed away after the lock was taken and another
/// one, holding a database of its own, is put in its place: the open is
/// refused before `SQLite` opens anything there, and the database planted in
/// the new directory is not opened (without the check it opens with the same
/// key). The control opens the database of the judged directory first.
#[test]
fn opening_the_database_after_the_profile_directory_was_replaced_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile");
    crate::test_files::create_dir(&profile).unwrap();
    let database = profile.join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    drop(Database::create(&database, &database_key()).unwrap());
    drop(
        files
            .open_database(&mut lock, &database_key())
            .expect("control: the database of the judged directory"),
    );

    let moved = crate::test_files::command("mv")
        .arg(&profile)
        .arg(directory.path().join("profile.old"))
        .status()
        .unwrap();
    assert!(moved.success(), "mv");
    crate::test_files::create_dir(&profile).unwrap();
    drop(Database::create(&database, &database_key()).unwrap());

    let refused = files.open_database(&mut lock, &database_key());

    assert_eq!(
        refused.err(),
        Some(StoreError::Io(std::io::ErrorKind::PermissionDenied))
    );
}
