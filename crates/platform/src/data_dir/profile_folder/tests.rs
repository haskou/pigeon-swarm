// SPDX-License-Identifier: AGPL-3.0-only
//! The folder of a profile against a real file system: which second name of
//! the key file goes, which one refuses the folder, and which locks are held.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use pigeon_fsio::test_files;
use pigeon_test_support::files;

use super::{HeldFolderError, prepare_held};
use crate::data_dir::{DataDir, DataDirError, private_tempdir, set_permission_bits};
use crate::key_files::{SiblingFile, create_new_atomically, remove_second_names_of_key_file};
use crate::place_check::effective_user;
use crate::profile_lock::{LockError, ProfileLock};

const DATABASE: &str = "profile.db";
const KEY_FILE: &str = "profile.db.rootkey";
const TEMPORARY: &str = "profile.db.rootkey.tmp-5";
const KEY: &[u8] = b"the sealed key";

/// The folder `folder`, held for the program `client`.
fn prepared(folder: &Path) -> Result<(DataDir, ProfileLock), HeldFolderError> {
    prepare_held(folder, "client", DATABASE)
}

/// A private folder, resolved, with the key file that a creation makes in it.
fn with_key_file() -> (tempfile::TempDir, PathBuf) {
    let guard = private_tempdir().unwrap();
    let folder = fs::canonicalize(guard.path()).unwrap().join("profile");
    drop(prepared(&folder).expect("a folder to use"));
    let mut lock = ProfileLock::acquire(&folder.join(DATABASE)).unwrap();
    create_new_atomically(lock.sibling_target(SiblingFile::KeyFile), KEY).unwrap();
    (guard, folder)
}

/// [`with_key_file`], stopped between the link of the key file and the removal
/// of its temporary.
fn stopped_after_the_link() -> (tempfile::TempDir, PathBuf) {
    let (guard, folder) = with_key_file();
    files::hard_link(folder.join(KEY_FILE), folder.join(TEMPORARY)).unwrap();
    (guard, folder)
}

fn number_of_names(file: &Path) -> u64 {
    fs::symlink_metadata(file).unwrap().nlink()
}

/// The entry that `prepared` refuses for its second name.
fn refused_for_a_second_name(folder: &Path) -> String {
    match prepared(folder) {
        Err(HeldFolderError::Folder(DataDirError::HardLinked { entry, .. })) => entry,
        other => panic!("not the refusal of a second name: {other:?}"),
    }
}

// ---- what goes ----

#[test]
fn a_temporary_that_is_the_key_file_goes_and_the_key_file_stays() {
    let (_guard, folder) = stopped_after_the_link();

    let (directory, _held) = prepared(&folder).expect("a folder to use");

    assert_eq!(directory.path(), folder);
    assert!(!folder.join(TEMPORARY).exists());
    assert_eq!(number_of_names(&folder.join(KEY_FILE)), 1);
    assert_eq!(fs::read(folder.join(KEY_FILE)).unwrap(), KEY);
}

#[test]
fn the_lock_of_the_profile_is_free_again_and_the_one_of_the_program_is_kept() {
    let (_guard, folder) = stopped_after_the_link();

    let (_directory, held) = prepared(&folder).expect("a folder to use");

    drop(ProfileLock::acquire(&folder.join(DATABASE)).expect("the profile can be opened"));
    assert!(held.is_lock_of(&folder.join("client")));
    assert!(matches!(
        prepared(&folder),
        Err(HeldFolderError::Lock { folder: named, cause: LockError::AlreadyHeld })
            if named == folder
    ));
}

#[test]
fn a_key_file_with_one_name_takes_no_lock_of_the_profile() {
    let (_guard, folder) = with_key_file();
    files::remove_file(folder.join("profile.db.lock")).unwrap();

    drop(prepared(&folder).expect("a folder to use"));

    assert!(!folder.join("profile.db.lock").exists());
}

#[test]
fn a_temporary_that_is_another_file_with_one_name_stays_and_refuses_nothing() {
    let (_guard, folder) = stopped_after_the_link();
    let other = folder.join("profile.db.rootkey.tmp-6");
    files::write(&other, b"another file").unwrap();

    drop(prepared(&folder).expect("a folder to use"));

    assert!(!folder.join(TEMPORARY).exists());
    assert_eq!(fs::read(&other).unwrap(), b"another file");
}

// ---- what stays and refuses the folder ----

#[test]
fn a_second_name_of_the_key_file_under_any_other_name_is_refused_and_kept() {
    for name in [
        "profile.db.rootkey.bak",
        "profile.db.rootkey.tmp",
        "profile.db.rootkey.tmp-",
        "profile.db.rootkey.tmp-5a",
        "profile.db.locator-10.tmp-5",
    ] {
        let (_guard, folder) = with_key_file();
        files::hard_link(folder.join(KEY_FILE), folder.join(name)).unwrap();

        let entry = refused_for_a_second_name(&folder);

        assert!(entry == KEY_FILE || entry == name, "{entry}");
        assert_eq!(number_of_names(&folder.join(name)), 2, "{name}");
        assert_eq!(number_of_names(&folder.join(KEY_FILE)), 2, "{name}");
    }
}

#[test]
fn a_second_name_outside_the_folder_is_refused_also_after_a_temporary_went() {
    let (guard, folder) = stopped_after_the_link();
    let outside = guard.path().join("outside");
    files::hard_link(folder.join(KEY_FILE), &outside).unwrap();

    assert_eq!(refused_for_a_second_name(&folder), KEY_FILE);

    assert_eq!(number_of_names(&outside), 2);
}

#[test]
fn a_temporary_that_is_another_file_is_kept_and_its_second_name_is_refused() {
    let (_guard, folder) = stopped_after_the_link();
    let other = folder.join("profile.db.rootkey.tmp-6");
    files::write(&other, b"another file").unwrap();
    files::hard_link(&other, folder.join("profile.db.rootkey.tmp-7")).unwrap();

    let entry = refused_for_a_second_name(&folder);

    assert!(entry.ends_with(".tmp-6") || entry.ends_with(".tmp-7"));
    assert_eq!(number_of_names(&other), 2);
    assert_eq!(number_of_names(&folder.join(KEY_FILE)), 1);
}

#[test]
fn a_second_name_of_another_file_of_the_profile_is_refused() {
    let (_guard, folder) = with_key_file();
    let database = folder.join(DATABASE);
    files::write(&database, b"the database").unwrap();
    files::hard_link(&database, folder.join("profile.db.tmp-5")).unwrap();

    let entry = refused_for_a_second_name(&folder);

    assert!(entry.starts_with(DATABASE), "{entry}");
    assert_eq!(number_of_names(&database), 2);
}

#[test]
fn a_link_in_the_place_of_the_key_file_is_no_key_file() {
    let (guard, folder) = with_key_file();
    let outside = guard.path().join("outside");
    files::rename(folder.join(KEY_FILE), &outside).unwrap();
    test_files::symlink(&outside, folder.join(KEY_FILE)).unwrap();
    // A second name of the link itself, not of the file it leads to.
    files::hard_link(folder.join(KEY_FILE), folder.join(TEMPORARY)).unwrap();

    refused_for_a_second_name(&folder);

    assert_eq!(number_of_names(&folder.join(TEMPORARY)), 2);
}

#[test]
fn a_key_file_of_another_owner_keeps_its_second_name() {
    let (_guard, folder) = stopped_after_the_link();
    let mut lock = ProfileLock::acquire(&folder.join(DATABASE)).unwrap();

    remove_second_names_of_key_file(&folder, &mut lock, effective_user() + 1).unwrap();
    assert_eq!(number_of_names(&folder.join(KEY_FILE)), 2);

    // The control: the same call for the owner of the file.
    remove_second_names_of_key_file(&folder, &mut lock, effective_user()).unwrap();
    assert_eq!(number_of_names(&folder.join(KEY_FILE)), 1);
}

// ---- the locks ----

#[test]
fn nothing_is_removed_while_another_program_holds_the_profile() {
    let (_guard, folder) = stopped_after_the_link();
    let other = ProfileLock::acquire(&folder.join(DATABASE)).unwrap();

    refused_for_a_second_name(&folder);
    assert!(folder.join(TEMPORARY).exists());

    drop(other);
    drop(prepared(&folder).expect("a folder to use once the profile is free"));
}

#[test]
fn nothing_is_removed_while_another_start_holds_the_program_lock() {
    let (_guard, folder) = stopped_after_the_link();
    let _first = ProfileLock::acquire(&folder.join("client")).unwrap();

    assert!(matches!(
        prepared(&folder),
        Err(HeldFolderError::Lock { .. })
    ));

    assert!(folder.join(TEMPORARY).exists());
}

/// The lock of a linked database is beside the file it leads to, so it says
/// nothing about the key file in this folder, and the folder over there was
/// not judged.
#[test]
fn nothing_is_removed_under_the_lock_of_a_database_elsewhere() {
    let (guard, folder) = stopped_after_the_link();
    let elsewhere = guard.path().join("elsewhere.db");
    files::write(&elsewhere, b"a database").unwrap();
    test_files::symlink(&elsewhere, folder.join(DATABASE)).unwrap();
    let key_file_elsewhere = guard.path().join("elsewhere.db.rootkey");
    files::write(&key_file_elsewhere, KEY).unwrap();
    files::hard_link(
        &key_file_elsewhere,
        guard.path().join("elsewhere.db.rootkey.tmp-5"),
    )
    .unwrap();

    refused_for_a_second_name(&folder);

    assert!(folder.join(TEMPORARY).exists());
    assert_eq!(number_of_names(&key_file_elsewhere), 2);
}

/// Each name the opens of the locks touch is judged before any of them: the
/// program lock is held here, so a lock tried first would be the answer.
#[test]
fn a_lock_file_with_a_second_name_is_refused_before_a_lock_is_tried() {
    for name in ["client", "client.lock", DATABASE, "profile.db.lock"] {
        let (guard, folder) = with_key_file();
        let _first = ProfileLock::acquire(&folder.join("client")).unwrap();
        if !folder.join(name).exists() {
            files::write(folder.join(name), b"").unwrap();
        }
        files::hard_link(folder.join(name), guard.path().join("outside")).unwrap();

        assert_eq!(refused_for_a_second_name(&folder), name);
    }
}

// ---- the refusals ----

#[test]
fn a_temporary_that_cannot_be_removed_is_named_and_both_names_stay() {
    // Root removes a file from a folder of any mode.
    assert_ne!(
        effective_user(),
        0,
        "this test needs a runner that is not root"
    );
    let (_guard, folder) = stopped_after_the_link();
    assert!(set_permission_bits(&folder, 0o500).unwrap());

    let refusal = prepared(&folder);
    // Restored before any assertion, so the temporary folder can be removed.
    assert!(set_permission_bits(&folder, 0o700).unwrap());

    match refusal {
        Err(HeldFolderError::Folder(DataDirError::Sweep { path, entry, .. })) => {
            assert_eq!((path, entry.as_str()), (folder.clone(), TEMPORARY));
        }
        other => panic!("not a removal that failed: {other:?}"),
    }
    assert_eq!(number_of_names(&folder.join(KEY_FILE)), 2);
}

/// A name that cannot be looked up is not taken for one that is not there.
#[test]
fn a_folder_whose_names_cannot_be_looked_up_is_refused_before_a_lock_is_tried() {
    // Root looks up a name in a folder of any mode.
    assert_ne!(
        effective_user(),
        0,
        "this test needs a runner that is not root"
    );
    let (_guard, folder) = with_key_file();
    assert!(set_permission_bits(&folder, 0o600).unwrap());

    let refusal = prepared(&folder);
    // Restored before any assertion, so the temporary folder can be removed.
    assert!(set_permission_bits(&folder, 0o700).unwrap());

    assert!(
        matches!(
            &refusal,
            Err(HeldFolderError::Folder(DataDirError::Read { source, .. }))
                if source.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "{refusal:?}"
    );
}

#[test]
fn a_loose_folder_is_refused_and_nothing_is_made_in_it() {
    let guard = private_tempdir().unwrap();
    let folder = guard.path().join("profile");
    files::create_dir(&folder).unwrap();
    assert!(set_permission_bits(&folder, 0o750).unwrap());

    assert!(matches!(
        prepared(&folder),
        Err(HeldFolderError::Folder(DataDirError::OpenToOthers { .. }))
    ));

    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
}

#[test]
fn a_program_lock_that_cannot_be_opened_names_the_folder_and_keeps_its_cause() {
    use std::error::Error as _;

    let (_guard, folder) = with_key_file();
    files::remove_file(folder.join("client.lock")).unwrap();
    files::create_dir(folder.join("client.lock")).unwrap();

    let refusal = prepared(&folder).expect_err("no lock can be taken");

    assert!(
        matches!(
            &refusal,
            HeldFolderError::Lock {
                cause: LockError::Io(_),
                ..
            }
        ),
        "{refusal:?}"
    );
    assert_eq!(
        refusal.to_string(),
        format!(
            "the lock of the program in the folder {} cannot be taken",
            folder.display()
        )
    );
    assert!(refusal.source().is_some());
}
