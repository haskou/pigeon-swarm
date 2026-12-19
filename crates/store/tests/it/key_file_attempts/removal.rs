// SPDX-License-Identifier: AGPL-3.0-only
//! The removal refusal and the clearing of a profile with a pending attempt.

use super::support::fixtures::{NONE, Profile, SUPERSEDED, entries, key_file, list_path, name};
use super::support::scripted_source::{DELETED, ScriptedSource};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{PlatformFiles, ProfileRemoved};
use std::path::Path;

/// Leaves the staging database `<db>.creating` beside the key file of
/// `database`: a key file is the leftover of a creation only beside it (spec
/// section 3.15.7, "Lifetime"), so a clearing without it removes nothing.
fn leave_staging(database: &Path) {
    let mut staging = database.as_os_str().to_owned();
    staging.push(".creating");
    pigeon_test_support::files::write(staging, b"a half-written database").unwrap();
}

/// S11.
#[test]
fn a_profile_with_a_pending_attempt_is_not_removed() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files
        .create(
            &mut lock,
            &key_file(0x20),
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    pigeon_test_support::files::write(&profile.database, b"database").unwrap();
    drop(lock);
    profile.record(&[1]);
    let before = [
        std::fs::read(&profile.database).ok(),
        profile.read(".rootkey"),
        profile.read(".t1-attempts"),
    ];
    let mut lock = profile.lock();
    let source = ScriptedSource::answering(&[]);

    assert_eq!(
        files.remove_profile(&mut lock, &source),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
    assert_eq!(source.asked(), NONE);

    let after = [
        std::fs::read(&profile.database).ok(),
        profile.read(".rootkey"),
        profile.read(".t1-attempts"),
    ];
    assert_eq!(after, before);
}

/// S12: clearing keeps the list,
/// removes the other leftovers, and the clean-up of the next creation at that path
/// removes the inherited item. The live entry stays listed, rewritten in place to
/// origin `0x02` once its key file is gone (spec section 3.15.7, Remove anyway: a
/// `0x01` entry that no locator of kind `0x10` names never protected a durable
/// wrap). A name not listed yet is appended with origin `0x02`: case CL9 of
/// `tests/it/key_file_removal/clearing.rs`.
#[test]
fn a_clearing_keeps_the_attempt_list_and_the_next_creation_cleans_it() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    leave_staging(&profile.database);
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);

    files.clear_incomplete_creation(&mut lock).unwrap();

    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(1).bytes().to_vec())],
        "the list is kept, its entry rewritten as superseded"
    );

    let source = ScriptedSource::answering(&[DELETED]);
    let report = files
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes()], "no longer live: removed");
    assert_eq!((report.retired, report.dropped_live), (1, 0));
    assert!(!list_path(&profile.database).exists());
}

/// S13.
#[test]
fn a_profile_whose_only_entry_is_live_is_removed_and_leaves_no_list() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    pigeon_test_support::files::write(&profile.database, b"database").unwrap();
    let mut lock = profile.lock();
    let source = ScriptedSource::answering(&[DELETED]);

    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_profile(&mut lock, &source),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(source.asked(), [name(1).bytes()], "its item goes too");
    assert!(!list_path(&profile.database).exists());
    assert!(profile.read(".rootkey").is_none());
    assert!(!profile.database.exists());
}

/// S14: a malformed list refuses the removal, and the clearing
/// keeps it as it is.
#[test]
fn a_malformed_attempt_list_refuses_removal_and_is_kept_by_clearing() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files
        .create(
            &mut lock,
            &key_file(0x20),
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    pigeon_test_support::files::write(&profile.database, b"database").unwrap();
    let malformed = vec![1, 0];
    pigeon_test_support::files::write(list_path(&profile.database), &malformed).unwrap();

    assert_eq!(
        files.remove_profile(&mut lock, &ScriptedSource::answering(&[])),
        Err(StoreError::KeyFile(KeyFileError::AttemptListMalformed))
    );
    assert!(profile.database.exists());
    assert!(profile.read(".rootkey").is_some());

    pigeon_test_support::files::remove_file(&profile.database).unwrap();
    leave_staging(&profile.database);
    files.clear_incomplete_creation(&mut lock).unwrap();

    assert!(profile.read(".rootkey").is_none());
    assert_eq!(profile.read(".t1-attempts"), Some(malformed));
}
