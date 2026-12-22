// SPDX-License-Identifier: AGPL-3.0-only
//! The start path from the arguments to the held folder, over a default folder
//! the test gives. No test here asks the platform for the real one.

use std::path::{Path, PathBuf};

use pigeon_platform::data_dir::{private_tempdir, set_permission_bits};
use pigeon_platform::default_dir::DefaultDirError;
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_test_support::files;

use super::{choose, open};
use crate::profile_dir::ProfileDirError;
use crate::start_refusal::StartRefusal;

/// A private folder, resolved, that stands for the base of the user.
fn base() -> (tempfile::TempDir, PathBuf) {
    let guard = private_tempdir().expect("a private folder");
    let resolved = std::fs::canonicalize(guard.path()).expect("the resolved path");
    (guard, resolved)
}

/// The names in `folder`.
fn names(folder: &Path) -> Vec<String> {
    files::read_dir(folder)
        .expect("the listing")
        .map(|entry| {
            let entry = entry.expect("an entry");
            entry.file_name().to_string_lossy().into_owned()
        })
        .collect()
}

#[test]
fn a_start_with_no_argument_opens_the_default_folder_and_makes_it_private() {
    let (_guard, base) = base();
    let default = base.join("pigeon-swarm");

    let chosen = choose(None, || Ok(default.clone())).expect("the default folder");
    let folder = open(&chosen).expect("a folder to use");

    assert_eq!(folder.path(), default);
    assert_eq!(
        pigeon_platform::key_files::permission_bits(&default).expect("the mode"),
        0o700
    );
    assert_eq!(names(&default), ["client.lock"]);
}

#[test]
fn a_refused_default_folder_ends_the_start_and_no_other_folder_is_made() {
    let (_guard, base) = base();
    let default = base.join("pigeon-swarm");
    files::create_dir(&default).expect("the folder");
    set_permission_bits(&default, 0o755).expect("its mode");

    let chosen = choose(None, || Ok(default.clone())).expect("the default folder");
    let refusal = open(&chosen).expect_err("others can read it");

    assert!(
        matches!(refusal, StartRefusal::Folder(ProfileDirError::Folder(_))),
        "{refusal:?}"
    );
    assert_eq!(names(&base), ["pigeon-swarm"]);
    assert_eq!(names(&default), Vec::<String>::new());
}

#[test]
fn no_default_folder_is_a_refusal_and_not_another_place() {
    let refusal = choose(None, || Err(DefaultDirError::NoHome)).expect_err("no home");

    assert!(
        matches!(
            refusal,
            StartRefusal::DefaultFolder(DefaultDirError::NoHome)
        ),
        "{refusal:?}"
    );
}

#[test]
fn a_named_folder_is_taken_and_the_default_one_is_not_asked_for() {
    let named = PathBuf::from("/named/profile");

    let chosen = choose(Some(named.clone()), || panic!("the default was asked for"));

    assert_eq!(chosen.expect("the named folder"), named);
}

#[test]
fn a_folder_is_in_use_while_the_first_start_holds_it_and_free_after() {
    let (_guard, base) = base();
    let profile = base.join("profile");
    let first = open(&profile).expect("the first start");

    let second = open(&profile).expect_err("the second start");
    assert!(
        matches!(&second, StartRefusal::InUse { folder } if *folder == profile),
        "{second:?}"
    );

    drop(first);
    open(&profile).expect("a start after the first one ended");
}

#[test]
fn a_folder_in_the_place_of_the_lock_file_is_a_broken_lock() {
    let (_guard, base) = base();
    let profile = base.join("profile");
    drop(open(&profile).expect("the first start makes the folder"));
    files::remove_file(profile.join("client.lock")).expect("the lock file goes");
    files::create_dir(profile.join("client.lock")).expect("a folder in its place");

    let refusal = open(&profile).expect_err("no lock can be taken");

    assert!(
        matches!(&refusal, StartRefusal::LockBroken { folder, .. } if *folder == profile),
        "{refusal:?}"
    );
}

#[test]
fn the_client_lock_leaves_the_lock_of_the_profile_to_the_account_library() {
    let (_guard, base) = base();
    let folder = open(&base.join("profile")).expect("a folder to use");

    let database = folder
        .path()
        .join(crate::backend::sdk_first_run::PROFILE_DATABASE_FILE);
    let held = ProfileLock::acquire(&database).expect("the lock of the profile is free");

    // The control: that lock is the one a second open of the profile meets.
    assert!(matches!(
        ProfileLock::acquire(&database),
        Err(LockError::AlreadyHeld)
    ));
    drop(held);
}
