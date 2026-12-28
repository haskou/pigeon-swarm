// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a key file that is alone: the order of a whole removal without the name of the
//! database, and nothing at all when the key file is not alone.

use super::support::fixtures::{DELETED, NO_EVENT, NO_FILE, Profile, name, t1_locator_bytes};
use super::support::log::{Event, Fault, Files, Log};
use super::support::store::{
    Store, T1_LOCATOR, database_key_file_and_hardware_removals, leave_staging,
};
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_platform::keystore::{FactorKind, FactorSource};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, PlatformFiles, ProfileRemoved};
use std::io;

/// Removes the key file that is alone through `files` and `store` under a fresh lock.
fn remove_alone(
    profile: &Profile,
    files: &dyn FileSystem,
    store: &dyn FactorSource,
) -> Result<Option<ProfileRemoved>, StoreError> {
    let mut lock = profile.lock();
    profile.files(files).remove_key_file_alone(&mut lock, store)
}

/// A T1 profile whose database is gone and whose side files stayed.
fn key_file_alone() -> Profile {
    let profile = Profile::t1(1).with_database();
    pigeon_test_support::files::remove_file(&profile.database).unwrap();
    profile
}

#[test]
fn a_key_file_that_is_alone_goes_in_the_order_of_a_profile_without_naming_the_database() {
    let profile = key_file_alone();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[DELETED]);
    let [database, after_the_database @ ..] = &database_key_file_and_hardware_removals()[..] else {
        panic!("a removal names files");
    };
    assert_eq!(*database, Event::FileRemove(TargetRole::Database));

    assert_eq!(
        remove_alone(&profile, &files, &store),
        Ok(Some(ProfileRemoved::Complete))
    );

    let mut expected = vec![Event::Available, Event::Retire(Vec::new())];
    expected.extend_from_slice(after_the_database);
    expected.extend([
        Event::Listing {
            key_file: false,
            t1_locator: true,
        },
        Event::FileRemove(T1_LOCATOR),
        Event::StoreRemove(name(1)),
        Event::Retire(vec![name(1)]),
    ]);
    assert_eq!(log.events(), expected);
    assert_eq!(profile.snapshot(), NO_FILE);
}

/// The call looks by itself, so a caller that did not look removes nothing.
#[test]
fn a_key_file_that_is_not_alone_stays_with_nothing_asked_or_written() {
    let staged = Profile::t1(1);
    leave_staging(&staged);
    let locator = Profile::new();
    locator.write(".locator-10", &t1_locator_bytes(1));
    let states = [
        ("a whole profile", Profile::t1(1).with_database()),
        ("a key file beside its staging database", staged),
        ("a locator alone", locator),
        ("nothing", Profile::new()),
    ];
    for (state, profile) in states {
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[]);

        assert_eq!(
            profile.files(&files).key_file_is_alone(),
            Ok(false),
            "{state}"
        );
        assert_eq!(remove_alone(&profile, &files, &store), Ok(None), "{state}");

        assert_eq!(log.events(), NO_EVENT, "{state}");
        assert_eq!(profile.snapshot(), before, "{state}");
    }
}

#[test]
fn a_look_finds_a_key_file_that_is_alone_and_changes_nothing() {
    let profile = key_file_alone();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(profile.files(&files).key_file_is_alone(), Ok(true));

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

#[test]
fn a_side_file_that_cannot_go_keeps_the_key_file_and_every_other_one_is_tried() {
    for (sidecar, suffix) in [
        (SiblingFile::Wal, "-wal"),
        (SiblingFile::Shm, "-shm"),
        (SiblingFile::Journal, "-journal"),
    ] {
        let profile = key_file_alone();
        let mut left = profile.snapshot();
        left.retain(|(file, _)| {
            let is_side_file = file.starts_with("profile.db-");
            !is_side_file || file.ends_with(suffix)
        });
        let log = Log::default();
        let fault = Fault::Remove(TargetRole::Sibling(sidecar));
        let files = Files::with(&profile, &log, &[fault]);
        let store = Store::present(&log, &[]);

        assert_eq!(
            remove_alone(&profile, &files, &store),
            Err(StoreError::Io(io::ErrorKind::Other)),
            "{suffix}"
        );

        assert_eq!(profile.snapshot(), left, "{suffix}");
        assert!(!log.listed_anything(), "{suffix}");
    }
}

/// A name that cannot be read is never taken for an absence.
#[test]
fn a_key_file_that_cannot_be_read_is_an_error_and_nothing_is_removed() {
    let profile = Profile::new();
    pigeon_test_support::files::create_dir(profile.path(".rootkey")).unwrap();
    profile.write("-wal", b"sidecar");
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    let looked = profile.files(&PlatformFiles).key_file_is_alone();
    let removed = remove_alone(&profile, &files, &Store::present(&log, &[]));

    assert!(matches!(looked, Err(StoreError::Io(_))), "{looked:?}");
    assert!(matches!(removed, Err(StoreError::Io(_))), "{removed:?}");
    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

#[test]
fn a_lock_of_another_database_and_a_source_of_another_kind_are_refused_before_any_read() {
    let profile = key_file_alone();
    let before = profile.snapshot();
    let other = Profile::new();
    let mut lock_of_another = other.lock();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(
        profile
            .files(&files)
            .remove_key_file_alone(&mut lock_of_another, &Store::present(&log, &[])),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        remove_alone(
            &profile,
            &files,
            &Store::of_kind(&log, FactorKind::LinuxTpm)
        ),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    assert_eq!(files.reads.get(), 0);
    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}
