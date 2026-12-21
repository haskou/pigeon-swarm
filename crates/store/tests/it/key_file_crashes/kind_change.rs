// SPDX-License-Identifier: AGPL-3.0-only
//! A kind change ([`KeyFiles::change_kind`]) from T1 to T0 under a crash at
//! every step.

use std::path::PathBuf;

use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, KindChanged, PlatformFiles};

use super::support::{
    CRASH_ERROR, Crash, CrashingFiles, KEY_FILE, Operation, every_crash, locator_of,
    profile_directory, tried_until,
};
use crate::key_files::{Keychain, key_file, locator, locator_path, wrap_of_kind};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// The order of a kind change from `0x10` to `0x01`: the new locator, the new
/// key file (the commit), then the old locator removed. Its name is listed
/// before the removal and its item removed after it, through the attempt
/// list (`key_file_attempts`).
const KIND_CHANGE_FROM_T1_TO_T0: [Operation; 3] = [
    Operation::Replace(locator_of(0x01)),
    Operation::Replace(KEY_FILE),
    Operation::Remove(locator_of(0x10)),
];

/// The index of the key file write in [`KIND_CHANGE_FROM_T1_TO_T0`]: from
/// there on the profile opens under the new kind.
const KIND_CHANGE_COMMIT: usize = 1;

/// What a kind change run left.
struct KindChangeRun {
    _directory: tempfile::TempDir,
    database: PathBuf,
    result: Result<KindChanged, StoreError>,
    tried: Vec<Operation>,
    removals_asked: usize,
}

/// A profile of kind `0x10`, then its change to `0x01` through a file system
/// that crashes at `crash`.
fn change_from_t1_to_t0_with_crash(crash: Crash) -> KindChangeRun {
    let (directory, database) = profile_directory();
    crate::key_files::create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let crashing = CrashingFiles::new(crash);
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let source = Keychain::deleting();
    let result = KeyFiles::new(&database, &crashing).unwrap().change_kind(
        &mut lock,
        &wrap_of_kind(0x01),
        Some(&locator(0x01)),
        &source,
        &KeyProtectionCharter::mint(),
    );
    KindChangeRun {
        _directory: directory,
        database,
        result,
        tried: crashing.attempted(),
        removals_asked: source.removals(),
    }
}

/// Whether a run with `crash` reached the commit of the kind change.
const fn committed(crash: Crash) -> bool {
    match crash {
        Crash::Before(index) => index > KIND_CHANGE_COMMIT,
        Crash::Never => true,
    }
}

/// A kind change that crashes nowhere writes the new locator, then the key
/// file, then removes the old locator, and is complete.
#[test]
fn a_kind_change_writes_the_new_locator_then_the_key_file_then_removes_the_old_locator() {
    let run = change_from_t1_to_t0_with_crash(Crash::Never);
    assert_eq!(run.result, Ok(KindChanged::Complete));
    assert_eq!(run.tried, KIND_CHANGE_FROM_T1_TO_T0);
}

/// No step follows a crash of a kind change.
#[test]
fn a_crash_at_any_step_of_a_kind_change_stops_it() {
    for crash in every_crash(KIND_CHANGE_FROM_T1_TO_T0.len()) {
        let run = change_from_t1_to_t0_with_crash(crash);
        assert_eq!(
            run.tried,
            tried_until(crash, &KIND_CHANGE_FROM_T1_TO_T0),
            "{crash:?}"
        );
    }
}

/// A crash before the commit is the error of the step; after the commit no
/// failure is an error: an old
/// locator that could not go is `OldFactorKept`.
#[test]
fn a_crash_of_a_kind_change_is_an_error_only_before_its_commit() {
    for crash in every_crash(KIND_CHANGE_FROM_T1_TO_T0.len()) {
        let run = change_from_t1_to_t0_with_crash(crash);
        let expected = match crash {
            Crash::Never => Ok(KindChanged::Complete),
            _ if committed(crash) => Ok(KindChanged::OldFactorKept),
            Crash::Before(_) => Err(CRASH_ERROR),
        };
        assert_eq!(run.result, expected, "{crash:?}");
    }
}

/// ADR 0008 section 2.10: a crash at any step leaves a key file whose kind has
/// its locator, the old one before the commit and the new one after it.
#[test]
fn a_crash_at_any_step_of_a_kind_change_leaves_a_key_file_whose_kind_has_its_locator() {
    for crash in every_crash(KIND_CHANGE_FROM_T1_TO_T0.len()) {
        let run = change_from_t1_to_t0_with_crash(crash);
        let expected_kind = if committed(crash) { 0x01 } else { 0x10 };
        let (read, found) = KeyFiles::new(&run.database, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap();
        assert_eq!(read.factor_kind(), expected_kind, "{crash:?}");
        assert_eq!(found, Some(locator(expected_kind)), "{crash:?}");
    }
}

/// The locator of the other kind is left by a crash after the new locator and
/// before the old one is removed, and neither the crash nor the read removes
/// it (section 2.3 rule 1): it goes only after a real unlock under the stored
/// kind (`database`,
/// `the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind`).
#[test]
fn a_crash_between_the_new_and_the_old_locator_leaves_the_stray_locator() {
    for crash in every_crash(KIND_CHANGE_FROM_T1_TO_T0.len()) {
        let run = change_from_t1_to_t0_with_crash(crash);
        let stray_left = matches!(crash, Crash::Before(1 | 2));
        let other_kind = if committed(crash) { 0x10 } else { 0x01 };
        assert_eq!(
            locator_path(&run.database, other_kind).exists(),
            stray_left,
            "{crash:?}"
        );
    }
}

/// The credential store is asked to remove the old item only once its
/// locator is gone: never after a crash at any step.
#[test]
fn the_old_item_is_removed_only_by_a_kind_change_that_completes() {
    for crash in every_crash(KIND_CHANGE_FROM_T1_TO_T0.len()) {
        let run = change_from_t1_to_t0_with_crash(crash);
        assert_eq!(
            run.removals_asked,
            usize::from(crash == Crash::Never),
            "{crash:?}"
        );
    }
}
