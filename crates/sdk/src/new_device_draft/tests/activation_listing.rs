// SPDX-License-Identifier: AGPL-3.0-only
//! The leftovers of an earlier attempt that an activation lists and clears
//! before it writes: a stale T1 locator is listed and removed, a name that
//! cannot be listed or removed leaves the activation going or stopped as
//! `Leftover`, and nothing of the draft is spent. Real profiles, real key
//! files, real `SQLCipher` databases.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use pigeon_platform::key_files::{KeyFileTarget, SiblingFile, TargetRole};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem as _, PlatformFiles},
};

use super::{
    activation::{
        activate, activate_with, database_path, key_file_path, names, sibling, staging_path,
        still_holds_everything,
    },
    drafted,
};
use crate::error::StoreCause;
use crate::{
    new_device_draft::ActivationError,
    test_file_system::{FileOverrides, Forwarding},
    test_files,
};

#[test]
fn the_leftovers_of_an_earlier_attempt_are_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::write(key_file_path(&database), b"a key file with no database").unwrap();
    test_files::write(staging_path(&database), b"a half-written database").unwrap();
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok());
    assert_eq!(names(&directory).len(), 2);
}

#[test]
fn a_staging_name_that_cannot_be_removed_stops_before_anything_is_made() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::create_dir(staging_path(&database)).unwrap();
    test_files::write(staging_path(&database).join("inside"), b"x").unwrap();
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::Leftover(_))));
    assert!(!database.exists());
    assert!(!key_file_path(&database).exists());
    assert!(still_holds_everything(&drafted));
}

/// The name of the T1 item of these tests: printable text, so a warning that
/// showed it would be caught as text.
const T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// Leaves a canonical locator of kind `0x10` naming [`T1_NAME`] at the path of
/// `database`, as an earlier T1 creation that crashed before its key file
/// would.
fn plant_a_stale_t1_locator(database: &Path) -> PathBuf {
    let locator = sibling(database, ".locator-10");
    test_files::write(&locator, [&[1, 0x10][..], T1_NAME].concat()).unwrap();
    locator
}

/// An attempt list with eight entries of origin `0x01`, the most it holds.
fn full_attempt_list() -> Vec<u8> {
    let mut list = vec![1, 8];
    for byte in 1..=8 {
        list.extend_from_slice(&[1, 0, 24]);
        list.extend_from_slice(&[byte; 24]);
    }
    list
}

/// S10: the first clear lists the name of a stale T1 locator with origin `0x02`
/// before it removes the locator, and the activation goes on.
#[test]
fn an_activation_over_a_stale_t1_locator_lists_it_and_activates() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = plant_a_stale_t1_locator(&database);
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok(), "{:?}", profile.err());
    assert!(!locator.exists(), "the stale locator is gone");
    let listed = [&[1, 1, 2, 0, 48][..], T1_NAME].concat();
    assert_eq!(
        fs::read(sibling(&database, ".t1-attempts")).unwrap(),
        listed
    );
}

/// S11, mutant q28: a stale name that cannot be listed (the list is full or
/// malformed) keeps its locator, and the activation still goes on: the list is
/// left as it was.
#[test]
fn an_activation_whose_stale_name_cannot_be_listed_still_activates_and_keeps_the_locator() {
    for list in [full_attempt_list(), vec![9, 0]] {
        let directory = tempfile::tempdir().unwrap();
        let database = database_path(&directory);
        let locator = plant_a_stale_t1_locator(&database);
        let list_path = sibling(&database, ".t1-attempts");
        test_files::write(&list_path, &list).unwrap();
        let drafted = drafted();

        let profile = activate(&drafted, &database);

        assert!(profile.is_ok(), "{:?}", profile.err());
        assert_eq!(
            fs::read(&locator).unwrap(),
            [&[1, 0x10][..], T1_NAME].concat()
        );
        assert_eq!(fs::read(&list_path).unwrap(), list);
    }
}

/// S12, mutant q28: a T1 locator that names no usable item is kept and not
/// listed, and the activation still goes on.
#[test]
fn an_activation_over_an_unusable_t1_locator_still_activates_and_keeps_it() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = sibling(&database, ".locator-10");
    test_files::write(&locator, b"left by a crash").unwrap();
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok(), "{:?}", profile.err());
    assert_eq!(fs::read(&locator).unwrap(), b"left by a crash");
    assert!(!sibling(&database, ".t1-attempts").exists());
}

/// The real file system, except that the staging database cannot be removed.
struct StagingStays;

impl FileOverrides for StagingStays {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Staging) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        PlatformFiles.remove(target)
    }
}

/// S13, mutant q29: a file that the first clear cannot remove is still
/// `Leftover`, with its own error, and nothing of the draft is spent. The rest
/// of the clear still ran (the locators go once
/// the key file went, here absent), so the stale T1 name is listed and its
/// locator is gone.
#[test]
fn a_file_failure_in_the_first_clear_is_still_leftover() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = plant_a_stale_t1_locator(&database);
    let drafted = drafted();

    let result = activate_with(&drafted, &database, &Forwarding(StagingStays));

    assert!(
        matches!(
            result,
            Err(ActivationError::Leftover(StoreCause(StoreError::Io(
                io::ErrorKind::PermissionDenied
            ))))
        ),
        "{:?}",
        result.err()
    );
    assert!(!database.exists());
    assert!(still_holds_everything(&drafted));
    assert!(
        !locator.exists(),
        "the stale locator went after its listing"
    );
    let listed = [&[1, 1, 2, 0, 48][..], T1_NAME].concat();
    assert_eq!(
        fs::read(sibling(&database, ".t1-attempts")).unwrap(),
        listed
    );
}
