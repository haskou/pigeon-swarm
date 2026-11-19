// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile (holder 3/7 H2r, H3r): the name is listed after the key file, then the item goes.

use super::support::fixtures::{
    DELETED, NO_ENTRY, NO_EVENT, NO_FILE, Profile, STALLED, SUPERSEDED, TEMPORARY_REASONS, name,
    unusable_t1_locators,
};
use super::support::log::{Event, Fault, Files, Log};
use super::support::store::{Store, T1_LOCATOR, database_key_file_and_hardware_removals, remove};
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_platform::keystore::{
    Availability, FactorKind, FactorSourceError, KeyLossReason, Removal, TemporaryReason,
};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::ProfileRemoved;
use std::io;

/// R1, mutants q1, q3, q7, q12 and q27: the store is asked once before the
/// first file operation; the database files, the key file and the hardware
/// locators go; the name is listed with origin `0x02` while the key file is gone
/// and its locator still there; the locator goes; the exact name is removed and
/// retired; nothing is left.
#[test]
fn removing_a_t1_profile_lists_its_name_after_the_key_file_and_then_removes_its_item() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[DELETED]).watching(&profile);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::Complete)
    );

    let mut expected = vec![Event::Available, Event::Retire(Vec::new())];
    expected.extend(database_key_file_and_hardware_removals());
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
    assert_eq!(
        store.seen_at_remove.lock().unwrap().clone(),
        [vec![(SUPERSEDED, name(1))]],
        "listed with origin 0x02 before the store was asked"
    );
    assert_eq!(profile.entries(), NO_ENTRY);
    assert_eq!(profile.snapshot(), NO_FILE);
}

/// R2, mutants q4 and q5: a store that answers `Temporary` refuses the removal,
/// for every reason, with every file and the list byte-equal and no removal
/// asked.
#[test]
fn a_store_that_is_not_ready_refuses_the_removal_with_nothing_written() {
    for reason in TEMPORARY_REASONS {
        let profile = Profile::t1(1).with_database();
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::answering(&log, Availability::Temporary(reason), &[]);

        assert_eq!(
            remove(&profile, &files, &store),
            Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)),
            "{reason:?}"
        );

        assert_eq!(log.events(), [Event::Available], "{reason:?}");
        assert_eq!(profile.snapshot(), before, "{reason:?}");
    }
}

/// R3 (escape E13): a profile with no locator of kind `0x10` asks the store
/// nothing.
#[test]
fn a_profile_without_a_t1_locator_asks_the_source_nothing() {
    for kind in [0x20, 0x01] {
        let profile = Profile::of_kind(kind).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::Complete),
            "{kind:#04x}"
        );

        assert_eq!(log.store_calls(), NO_EVENT, "{kind:#04x}");
        assert_eq!(profile.snapshot(), NO_FILE, "{kind:#04x}");
    }
}

/// R4 (pins the residual of card PS-963), mutant q6: with no store present the
/// files still go, the removal of the item fails, and the name stays listed.
#[test]
fn an_absent_store_still_removes_the_files_and_keeps_the_name_listed() {
    for reason in [
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::WrongAdapter,
    ] {
        let profile = Profile::t1(1).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let answer = Err(FactorSourceError::Temporary(reason));
        let store = Store::answering(&log, Availability::Absent, &[answer]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::T1ItemKept),
            "{reason:?}"
        );

        assert_eq!(profile.entries(), [(SUPERSEDED, name(1))], "{reason:?}");
        assert!(profile.read(".rootkey").is_none());
        assert!(!profile.database.exists());
        assert!(profile.read(".locator-10").is_none());
    }
}

/// R5 (pins the residual of card PS-963), mutant q13: a store that answered and
/// then fails the removal (every temporary reason, both key-loss reasons, or a
/// pending absence) keeps the name listed, and the outcome says so.
#[test]
fn a_store_that_fails_after_it_answered_keeps_the_name_listed() {
    let mut answers: Vec<Result<Removal, FactorSourceError>> = TEMPORARY_REASONS
        .into_iter()
        .map(|reason| Err(FactorSourceError::Temporary(reason)))
        .collect();
    answers.extend([
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
        Ok(Removal::AbsentPending),
    ]);
    for answer in answers {
        let profile = Profile::t1(1).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[answer]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::T1ItemKept),
            "{answer:?}"
        );

        assert_eq!(store.removed(), [name(1)], "{answer:?}");
        assert_eq!(profile.entries(), [(SUPERSEDED, name(1))], "{answer:?}");
        assert!(profile.read(".rootkey").is_none(), "{answer:?}");
        assert!(profile.read(".locator-10").is_none(), "{answer:?}");
    }
}

/// R6 (escape E11), mutant q14: the outcome of the T1 locator outranks a failed
/// hardware locator; a failed hardware locator alone is `LocatorKept`.
#[test]
fn the_t1_outcome_outranks_a_failed_hardware_locator() {
    let hardware = Fault::Remove(TargetRole::Sibling(SiblingFile::Locator(0x01)));

    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[STALLED]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::T1ItemKept)
    );

    let profile = Profile::of_kind(0x20).with_database();
    profile.write(".locator-10", b"left by a crash");
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::UnusableT1LocatorKept)
    );

    let profile = Profile::of_kind(0x20).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::LocatorKept)
    );
}

/// R7 (escape E9), mutants q10 and q11: an unusable locator of kind `0x10` asks
/// the store nothing, is not listed, and stays byte for byte after the files
/// went.
#[test]
fn an_unusable_t1_locator_asks_nothing_and_stays_after_the_files_go() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::of_kind(0x20).with_database();
        profile.write(".locator-10", &unusable);
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[]);
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::UnusableT1LocatorKept),
            "{shown:?}"
        );

        assert_eq!(log.store_calls(), NO_EVENT, "{shown:?}");
        assert!(!log.listed_anything(), "{shown:?}");
        assert_eq!(
            profile.snapshot(),
            [("profile.db.locator-10".to_owned(), unusable.clone())],
            "{shown:?}"
        );
    }
}

/// R8, mutant q9: a locator of kind `0x10` that cannot be read stops the removal
/// before anything is written or removed, and the store is not asked.
#[test]
fn a_t1_locator_that_cannot_be_read_stops_the_removal_with_nothing_removed() {
    let profile = Profile::t1(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::T1LocatorRead]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// R9 (escape E8), mutant q8: a source of another kind refuses the removal
/// before any read.
#[test]
fn a_source_of_another_kind_refuses_the_removal_before_any_read() {
    for kind in [FactorKind::LinuxTpm, FactorKind::MacosSe, FactorKind::None] {
        let profile = Profile::t1(1).with_database();
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::of_kind(&log, kind);

        assert_eq!(
            remove(&profile, &files, &store),
            Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
            "{kind:?}"
        );

        assert_eq!(files.reads.get(), 0, "{kind:?}: no read");
        assert_eq!(log.events(), NO_EVENT, "{kind:?}");
        assert_eq!(profile.snapshot(), before, "{kind:?}");
    }
}

/// R10 (escape E8): the lock of another database is refused before the source is
/// asked anything, even its kind, and before any read.
#[test]
fn a_lock_of_another_database_asks_the_source_nothing() {
    let profile = Profile::t1(1).with_database();
    let other = Profile::new();
    let mut lock_of_another = other.lock();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[]);

    assert_eq!(
        profile
            .files(&files)
            .remove_profile(&mut lock_of_another, &store),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    assert_eq!(store.kind_asked(), 0);
    assert_eq!(files.reads.get(), 0);
    assert_eq!(log.events(), NO_EVENT);
}
