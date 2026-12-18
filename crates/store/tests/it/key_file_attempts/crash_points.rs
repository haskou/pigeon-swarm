// SPDX-License-Identifier: AGPL-3.0-only
//! The crash points of a T1 creation and the refusals of the attempt methods.

use super::support::fixtures::{NONE, Profile, key_file, list_path, listed, name, prepared};
use super::support::scripted_source::{DELETED, PENDING, ScriptedSource};
use super::support::steps::{Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::Removal;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::PlatformFiles;

/// S15: k0, c3, c3b and c4, each followed by a clean-up. The
/// other points are answers of the store, not file states: c1, c2 and c5 are the
/// `AbsentPending`, `AbsentFinal` and `Deleted` rows of S7 and S17; c6 and c7 (the
/// retire write lost) are S10; k1 is the barrier of the shared atomic write,
/// before which no attempt is minted (P3).
#[test]
fn every_crash_point_of_a_t1_creation_is_recovered_by_a_clean_up() {
    // k0: the list write fails: no entry, no attempt.
    let profile = Profile::new();
    let mut lock = profile.lock();
    let steps = Steps::failing(Step::Record);
    assert!(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .is_err()
    );
    assert!(!list_path(&profile.database).exists());
    drop(lock);

    // c3: the item exists, nothing else was written: not live, removed.
    // c3b: locator-10 written, the key file not: not live, removed.
    for failing in [Step::LocatorWrite, Step::KeyFileCreate] {
        let profile = Profile::new();
        let mut lock = profile.lock();
        let steps = Steps::failing(failing);
        let files = profile.files(&steps);
        let attempt = files
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .unwrap();
        assert!(
            files
                .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
                .is_err()
        );
        let source = ScriptedSource::answering(&[DELETED]);

        let report = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
            .unwrap();

        assert_eq!(source.asked(), [name(1).bytes()], "{failing:?}");
        assert_eq!(report.retired, 1, "{failing:?}");
        assert!(!list_path(&profile.database).exists(), "{failing:?}");
    }

    // c4: the key file is durable and the entry still listed: live, dropped
    // without a call.
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    let source = ScriptedSource::answering(&[]);
    let mut lock = profile.lock();
    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(source.asked(), NONE);
    assert_eq!(report.dropped_live, 1);
    assert!(!list_path(&profile.database).exists());
}

/// S16.
#[test]
fn every_attempt_method_refuses_the_lock_of_another_database_before_any_io() {
    let one = Profile::new();
    let two = Profile::new();
    let mut lock_of_one = one.lock();
    let steps = Steps::recording();
    let files_of_two = two.files(&steps);
    let source = ScriptedSource::answering(&[]);

    assert_eq!(
        files_of_two
            .record_attempt(&mut lock_of_one, prepared(1), &KeyProtectionCharter::mint())
            .err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        files_of_two.clean_up_attempts(&mut lock_of_one, &source, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        files_of_two.remove_profile(&mut lock_of_one, &source),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(steps.calls(), 0, "no read, write or remove");

    // The staging database under an attempt: `tests/it/key_files.rs`, which holds
    // the one real key derivation of the store tests.
    let attempt = one
        .files(&PlatformFiles)
        .record_attempt(&mut lock_of_one, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(
        files_of_two.create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(steps.calls(), 0, "no read, write or remove");
    assert!(!two.directory.path().join("profile.db.rootkey").exists());
}

/// S17: a set-up that failed after its item was
/// created keeps its entry; a clean-up in the same boot keeps it, one from
/// another boot retires it.
#[test]
fn a_failed_set_up_keeps_its_entry_until_a_removal_from_another_boot() {
    let profile = Profile::new();
    profile.record(&[1]);
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);

    let same_boot = ScriptedSource::answering(&[PENDING]);
    files
        .clean_up_attempts(&mut lock, &same_boot, &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(listed(&profile.database), [name(1).bytes()]);

    let another_boot = ScriptedSource::answering(&[Ok(Removal::AbsentFinal)]);
    files
        .clean_up_attempts(&mut lock, &another_boot, &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(listed(&profile.database), NONE);
}

/// S18: a clean-up run through the reborrow while
/// the attempt lives retires its entry; the creation then writes nothing.
#[test]
fn a_t1_creation_whose_entry_was_retired_writes_nothing() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let mut attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let source = ScriptedSource::answering(&[DELETED]);
    files
        .clean_up_attempts(attempt.lock_mut(), &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::AttemptNotListed))
    );

    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
}

/// An attempt pairs only with a key file of
/// kind 0x10. Any other kind is refused before a write, and the entry stays
/// listed, so no item is left without a record.
#[test]
fn a_t1_creation_with_a_key_file_of_another_kind_writes_nothing_and_keeps_the_entry() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x20), &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
}
