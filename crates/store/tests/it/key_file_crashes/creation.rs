// SPDX-License-Identifier: AGPL-3.0-only
//! The creation of a profile ([`KeyFiles::create`]) under a crash at every step.

use std::path::Path;

use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator, PlatformFiles};

use super::support::{
    CRASH_ERROR, Crash, CrashingFiles, KEY_FILE, Operation, every_crash, files_beside_the_lock,
    locator_of, profile_directory, tried_until,
};
use crate::key_files::{key_file, locator};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// The order of a creation with a locator of kind `0x01`: the locator, then
/// the key file, created exclusively.
const CREATION_WITH_A_LOCATOR: [Operation; 2] = [
    Operation::Replace(locator_of(0x01)),
    Operation::CreateNew(KEY_FILE),
];

/// The order of a password-only creation: the key file alone.
const PASSWORD_ONLY_CREATION: [Operation; 1] = [Operation::CreateNew(KEY_FILE)];

/// A creation of `key_file` and `locator` at `database` through a file system
/// that crashes at `crash`; returns its result and what it tried.
fn create_with_crash(
    database: &Path,
    crash: Crash,
    key_file: &KeyFile,
    locator: Option<&Locator>,
) -> (Result<(), StoreError>, Vec<Operation>) {
    let crashing = CrashingFiles::new(crash);
    let mut lock = ProfileLock::acquire(database).unwrap();
    let result = KeyFiles::new(database, &crashing).unwrap().create(
        &mut lock,
        key_file,
        locator,
        &KeyProtectionCharter::mint(),
    );
    (result, crashing.attempted())
}

/// A creation that crashes nowhere writes the locator, then the key file, and
/// nothing else: the order every crash below is taken from.
#[test]
fn a_creation_with_a_locator_writes_the_locator_then_the_key_file() {
    let (_directory, database) = profile_directory();
    let (result, tried) = create_with_crash(
        &database,
        Crash::Never,
        &key_file(0x01),
        Some(&locator(0x01)),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(tried, CREATION_WITH_A_LOCATOR);
}

/// A password-only creation writes the key file alone.
#[test]
fn a_password_only_creation_writes_the_key_file_alone() {
    let (_directory, database) = profile_directory();
    let (result, tried) = create_with_crash(&database, Crash::Never, &key_file(0x20), None);
    assert_eq!(result, Ok(()));
    assert_eq!(tried, PASSWORD_ONLY_CREATION);
}

/// A crash at any step of a creation is its error, and no step follows it.
#[test]
fn a_crash_at_any_step_of_a_creation_stops_it_with_the_error_of_the_step() {
    for crash in every_crash(CREATION_WITH_A_LOCATOR.len()) {
        let (_directory, database) = profile_directory();
        let (result, tried) =
            create_with_crash(&database, crash, &key_file(0x01), Some(&locator(0x01)));
        let expected = if crash == Crash::Never {
            Ok(())
        } else {
            Err(CRASH_ERROR)
        };
        assert_eq!(result, expected, "{crash:?}");
        assert_eq!(
            tried,
            tried_until(crash, &CREATION_WITH_A_LOCATOR),
            "{crash:?}"
        );
    }
}

/// A crash before the locator of a creation leaves no file of the profile.
#[test]
fn a_crash_before_the_locator_of_a_creation_leaves_no_file() {
    let (directory, database) = profile_directory();
    let (result, _) = create_with_crash(
        &database,
        Crash::Before(0),
        &key_file(0x01),
        Some(&locator(0x01)),
    );
    assert_eq!(result, Err(CRASH_ERROR));
    assert_eq!(
        files_beside_the_lock(directory.path()),
        Vec::<String>::new()
    );
}

/// A crash before the key file of a creation leaves the locator alone: no
/// key file names it, so there is no profile.
#[test]
fn a_crash_before_the_key_file_of_a_creation_leaves_only_the_locator() {
    let (directory, database) = profile_directory();
    let (result, _) = create_with_crash(
        &database,
        Crash::Before(1),
        &key_file(0x01),
        Some(&locator(0x01)),
    );
    assert_eq!(result, Err(CRASH_ERROR));
    assert_eq!(
        files_beside_the_lock(directory.path()),
        ["profile.db.locator-01"]
    );
    assert_eq!(
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .err(),
        Some(StoreError::KeyFile(KeyFileError::NoProfile))
    );
}

/// A crash before the key file of a password-only creation leaves no file.
#[test]
fn a_crash_before_the_key_file_of_a_password_only_creation_leaves_no_file() {
    let (directory, database) = profile_directory();
    let (result, _) = create_with_crash(&database, Crash::Before(0), &key_file(0x20), None);
    assert_eq!(result, Err(CRASH_ERROR));
    assert_eq!(
        files_beside_the_lock(directory.path()),
        Vec::<String>::new()
    );
}

/// After a crash at any step, the next creation completes the profile with its
/// own locator: what the crash left is not taken for a profile.
#[test]
fn the_creation_after_a_crash_at_any_step_completes_the_profile() {
    let second_locator = Locator::new(0x01, vec![0x77; 100]).unwrap();
    for step in 0..CREATION_WITH_A_LOCATOR.len() {
        let (_directory, database) = profile_directory();
        let (crashed, _) = create_with_crash(
            &database,
            Crash::Before(step),
            &key_file(0x01),
            Some(&locator(0x01)),
        );
        assert_eq!(crashed, Err(CRASH_ERROR), "step {step}");
        let (completed, _) = create_with_crash(
            &database,
            Crash::Never,
            &key_file(0x01),
            Some(&second_locator),
        );
        assert_eq!(completed, Ok(()), "step {step}");
        let (read, found) = KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap();
        assert!(read == key_file(0x01), "step {step}");
        assert_eq!(found, Some(second_locator.clone()), "step {step}");
    }
}
