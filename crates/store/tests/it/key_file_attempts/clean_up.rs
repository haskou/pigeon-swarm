// SPDX-License-Identifier: AGPL-3.0-only
//! The clean-up of the attempt list and its live rule.

use super::support::fixtures::{
    NONE, Profile, key_file, key_file_path, list_path, listed, name, t1_locator_path,
};
use super::support::scripted_source::{DELETED, PENDING, STALLED, ScriptedSource};
use super::support::steps::{Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{
    FactorKind, FactorSourceError, KeyLossReason, Removal, TemporaryReason,
};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{CleanUpReport, LOCATOR_MAX_LEN, Locator, PlatformFiles};

/// S3.
#[test]
fn a_clean_up_removes_only_listed_names() {
    let profile = Profile::new();
    profile.record(&[1, 2]);
    let source = ScriptedSource::answering(&[DELETED, DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes(), name(2).bytes()]);
    assert_eq!(
        report,
        CleanUpReport {
            retired: 2,
            ..CleanUpReport::default()
        }
    );
    assert!(!list_path(&profile.database).exists());
}

/// S4: the live name is never asked for, and its entry goes.
#[test]
fn a_clean_up_never_removes_the_live_locator_name() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    profile.record(&[2]);
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(source.asked(), [name(2).bytes()]);
    assert_eq!((report.retired, report.dropped_live), (1, 1));
    assert!(!list_path(&profile.database).exists());
    assert!(
        profile.read(".locator-10").is_some(),
        "the live locator stays"
    );
}

/// S5: under a header of another kind, a listed name in locator-10
/// is a stray, and its item is removed.
#[test]
fn a_listed_name_held_by_a_stray_locator_under_another_header_kind_is_removed() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files
        .create(
            &mut lock,
            &key_file(0x02),
            Some(&Locator::new(0x02, vec![7; 8]).unwrap()),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    drop(lock);
    profile.record(&[1]);
    let mut stray = vec![1, 0x10];
    stray.extend_from_slice(name(1).bytes());
    pigeon_test_support::files::write(t1_locator_path(&profile.database), stray).unwrap();
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    files
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes()]);
    assert_eq!(listed(&profile.database), NONE);
}

/// What S6 does to a T1 profile with a live entry before its clean-up.
#[derive(Debug)]
enum UnknownLiveState {
    /// A key file that does not decode.
    UndecodableKeyFile,
    /// A header of kind 0x10 and a locator-10 that does not decode.
    UndecodableLocator,
    /// A header of kind 0x10 and no locator-10.
    NoLocator,
    /// A header of kind 0x10 and a locator-10 above its cap.
    OversizedLocator,
}

/// S6: a key file that does not decode, or a header of
/// kind 0x10 whose locator is unusable (undecodable, absent or oversized), is an
/// unknown live state: nothing is asked or removed.
#[test]
fn a_clean_up_removes_nothing_when_the_live_state_is_unknown() {
    for state in [
        UnknownLiveState::UndecodableKeyFile,
        UnknownLiveState::UndecodableLocator,
        UnknownLiveState::NoLocator,
        UnknownLiveState::OversizedLocator,
    ] {
        let profile = Profile::new();
        profile.t1_profile_with_a_live_entry(1);
        profile.record(&[2]);
        let (key_file, locator) = (
            key_file_path(&profile.database),
            t1_locator_path(&profile.database),
        );
        match state {
            UnknownLiveState::UndecodableKeyFile => {
                pigeon_test_support::files::write(key_file, [1, 2, 3]).unwrap();
            }
            UnknownLiveState::UndecodableLocator => {
                pigeon_test_support::files::write(locator, [9, 9, 9]).unwrap();
            }
            UnknownLiveState::NoLocator => {
                pigeon_test_support::files::remove_file(locator).unwrap();
            }
            UnknownLiveState::OversizedLocator => {
                let mut oversized = vec![1, 0x10];
                oversized.resize(LOCATOR_MAX_LEN + 1, 7);
                pigeon_test_support::files::write(locator, oversized).unwrap();
            }
        }
        let before = profile.read(".t1-attempts");
        let source = ScriptedSource::answering(&[DELETED, DELETED]);
        let mut lock = profile.lock();

        let cleaned = profile.files(&PlatformFiles).clean_up_attempts(
            &mut lock,
            &source,
            &KeyProtectionCharter::mint(),
        );

        assert!(cleaned.is_err(), "{state:?}");
        assert_eq!(source.asked(), NONE, "{state:?}");
        assert_eq!(profile.read(".t1-attempts"), before, "{state:?}");
    }
}

/// S7: an entry is retired only on `Deleted` or
/// `AbsentFinal`, never on `AbsentPending` or an error of any class.
#[test]
fn a_clean_up_retires_only_on_deleted_or_absent_final() {
    let mut rows = vec![
        (DELETED, true),
        (Ok(Removal::AbsentFinal), true),
        (PENDING, false),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
            false,
        ),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
            false,
        ),
    ];
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::Busy,
        TemporaryReason::PermissionDenied,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::ServiceInterrupted,
        TemporaryReason::WrongAdapter,
        TemporaryReason::AdapterFault,
        TemporaryReason::Unclassified,
    ] {
        rows.push((Err(FactorSourceError::Temporary(reason)), false));
    }
    for (answer, retires) in rows {
        let profile = Profile::new();
        profile.record(&[1]);
        let source = ScriptedSource::answering(&[answer]);
        let mut lock = profile.lock();

        let report = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
            .unwrap();

        assert_eq!(listed(&profile.database).is_empty(), retires, "{answer:?}");
        assert_eq!(report.retired, usize::from(retires), "{answer:?}");
        assert_eq!(report.stopped, answer.is_err(), "{answer:?}");
    }
}

/// S8: the run stops at its first error; what it retired before
/// is still written.
#[test]
fn a_clean_up_stops_at_the_first_temporary_failure() {
    let profile = Profile::new();
    profile.record(&[1, 2, 3]);
    let source = ScriptedSource::answering(&[STALLED]);
    let mut lock = profile.lock();
    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(source.asked().len(), 1, "one call, one bound");
    assert_eq!((report.kept, report.stopped), (3, true));
    drop(lock);

    let source = ScriptedSource::answering(&[DELETED, STALLED]);
    let mut lock = profile.lock();
    profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes(), name(2).bytes()]);
    assert_eq!(
        listed(&profile.database),
        [name(2).bytes(), name(3).bytes()]
    );
}

/// S9.
#[test]
fn a_clean_up_with_a_source_of_another_kind_asks_nothing() {
    let profile = Profile::new();
    profile.record(&[1]);
    let before = profile.read(".t1-attempts");
    for kind in [
        FactorKind::LinuxTpm,
        FactorKind::WindowsTpm,
        FactorKind::None,
    ] {
        let source = ScriptedSource::of_kind(kind);
        let mut lock = profile.lock();

        let cleaned = profile.files(&PlatformFiles).clean_up_attempts(
            &mut lock,
            &source,
            &KeyProtectionCharter::mint(),
        );

        assert_eq!(
            cleaned,
            Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
            "{kind:?}"
        );
        assert_eq!(source.asked(), NONE);
        assert_eq!(profile.read(".t1-attempts"), before);
    }
}

/// S10.
#[test]
fn a_failed_retire_write_keeps_every_entry() {
    let profile = Profile::new();
    profile.record(&[1, 2]);
    let before = profile.read(".t1-attempts");
    let source = ScriptedSource::answering(&[DELETED, DELETED]);
    let steps = Steps::failing(Step::Retire);
    let mut lock = profile.lock();

    let cleaned =
        profile
            .files(&steps)
            .clean_up_attempts(&mut lock, &source, &KeyProtectionCharter::mint());

    assert!(matches!(cleaned, Err(StoreError::Io(_))), "{cleaned:?}");
    assert_eq!(profile.read(".t1-attempts"), before);
}
