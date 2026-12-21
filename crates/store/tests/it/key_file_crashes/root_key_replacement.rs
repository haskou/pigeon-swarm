// SPDX-License-Identifier: AGPL-3.0-only
//! The re-wrap of the root key ([`KeyFiles::replace_root_key`]) under a crash
//! at every step.

use std::path::Path;

use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use super::support::{
    CRASH_ERROR, Crash, CrashingFiles, KEY_FILE, Operation, another_wrap_of_kind, every_crash,
    profile_directory, tried_until,
};
use crate::key_files::{key_file, key_file_path, locator, wrap_of_kind};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// The order of a root-key replacement: the key file, replaced in one atomic
/// write; the locator is never touched.
const ROOT_KEY_REPLACEMENT: [Operation; 1] = [Operation::Replace(KEY_FILE)];

/// A profile of kind `0x01` at `database`, then a replacement of its root key
/// through a file system that crashes at `crash`; returns the replacement's
/// result and what it tried.
fn replace_with_crash(database: &Path, crash: Crash) -> (Result<(), StoreError>, Vec<Operation>) {
    crate::key_files::create(database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let crashing = CrashingFiles::new(crash);
    let mut lock = ProfileLock::acquire(database).unwrap();
    let result = KeyFiles::new(database, &crashing)
        .unwrap()
        .replace_root_key(
            &mut lock,
            &another_wrap_of_kind(0x01),
            &KeyProtectionCharter::mint(),
        );
    (result, crashing.attempted())
}

/// A replacement that crashes nowhere writes the key file alone: the order
/// the crash below is taken from.
#[test]
fn a_root_key_replacement_writes_the_key_file_alone() {
    let (_directory, database) = profile_directory();
    let (result, tried) = replace_with_crash(&database, Crash::Never);
    assert_eq!(result, Ok(()));
    assert_eq!(tried, ROOT_KEY_REPLACEMENT);
}

/// A crash at any step of a replacement is its error, and no step follows it.
#[test]
fn a_crash_at_any_step_of_a_root_key_replacement_stops_it_with_the_error_of_the_step() {
    for crash in every_crash(ROOT_KEY_REPLACEMENT.len()) {
        let (_directory, database) = profile_directory();
        let (result, tried) = replace_with_crash(&database, crash);
        let expected = if crash == Crash::Never {
            Ok(())
        } else {
            Err(CRASH_ERROR)
        };
        assert_eq!(result, expected, "{crash:?}");
        assert_eq!(
            tried,
            tried_until(crash, &ROOT_KEY_REPLACEMENT),
            "{crash:?}"
        );
    }
}

/// After a crash at any step of a replacement the profile opens with either
/// the old or the new root key, the database key and the locator unchanged.
#[test]
fn a_crash_at_any_step_of_a_root_key_replacement_leaves_the_old_or_the_new_root_key() {
    for crash in every_crash(ROOT_KEY_REPLACEMENT.len()) {
        let (_directory, database) = profile_directory();
        let _ = replace_with_crash(&database, crash);
        let (read, found) = KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap();
        let expected_root_key = if crash == Crash::Never {
            another_wrap_of_kind(0x01)
        } else {
            wrap_of_kind(0x01)
        };
        assert!(read.root_key == expected_root_key, "{crash:?}");
        assert!(
            read.database_key == key_file(0x01).database_key,
            "{crash:?}"
        );
        assert_eq!(found, Some(locator(0x01)), "{crash:?}");
    }
}

/// A crash before the write of a replacement keeps the stored key file byte
/// for byte.
#[test]
fn a_crash_before_a_root_key_replacement_keeps_the_key_file_bytes() {
    let (_directory, database) = profile_directory();
    crate::key_files::create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let before = std::fs::read(key_file_path(&database)).unwrap();
    let crashing = CrashingFiles::new(Crash::Before(0));
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let result = KeyFiles::new(&database, &crashing)
        .unwrap()
        .replace_root_key(
            &mut lock,
            &another_wrap_of_kind(0x01),
            &KeyProtectionCharter::mint(),
        );
    assert_eq!(result, Err(CRASH_ERROR));
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}
