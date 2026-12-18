// SPDX-License-Identifier: AGPL-3.0-only
//! Recording an attempt and creating a T1 profile from it.

use super::support::fixtures::{NONE, Profile, key_file, listed, name, prepared, wrap_of_kind};
use super::support::scripted_source::ScriptedSource;
use super::support::steps::{Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{Locator, PlatformFiles};

/// S1: the entry goes only after the locator and the key file are
/// written, and a failure at either keeps it.
#[test]
fn a_t1_creation_drops_its_entry_only_after_both_barriers() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let steps = Steps::recording();
    let files = profile.files(&steps);

    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    assert_eq!(
        attempt.locator().bytes(),
        name(1).bytes(),
        "the token owns the name"
    );
    files
        .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(listed(&profile.database), NONE);
    let (read, locator) = files.read_for_unlock().unwrap();
    assert_eq!(read.factor_kind(), 0x10);
    assert_eq!(locator.unwrap().payload(), name(1).bytes());

    for failing in [Step::LocatorWrite, Step::KeyFileCreate] {
        let profile = Profile::new();
        let mut lock = profile.lock();
        let steps = Steps::failing(failing);
        let files = profile.files(&steps);
        let attempt = files
            .record_attempt(&mut lock, prepared(2), &KeyProtectionCharter::mint())
            .unwrap();

        assert!(
            files
                .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
                .is_err()
        );

        assert_eq!(listed(&profile.database), [name(2).bytes()], "{failing:?}");
        assert!(!steps.order().contains(&Step::Retire), "{failing:?}");
        assert!(profile.read(".rootkey").is_none(), "{failing:?}");
    }
}

/// S2: no T1 locator is written without a recorded attempt.
#[test]
fn a_bare_t1_locator_is_refused_by_create_and_change_kind() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let t1_locator = Locator::new(0x10, name(1).bytes().to_vec()).unwrap();

    assert_eq!(
        files.create(
            &mut lock,
            &key_file(0x10),
            Some(&t1_locator),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt))
    );
    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());

    files
        .create(
            &mut lock,
            &key_file(0x20),
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    let before = profile.read(".rootkey");
    assert_eq!(
        files.change_kind(
            &mut lock,
            &wrap_of_kind(0x10),
            Some(&t1_locator),
            &ScriptedSource::answering(&[]),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt))
    );
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
}

/// Criterion 2: a full list makes a new set-up a temporary failure.
#[test]
fn a_full_list_refuses_a_ninth_attempt_with_nothing_written() {
    let profile = Profile::new();
    profile.record(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let before = profile.read(".t1-attempts");
    let mut lock = profile.lock();

    let refused = profile
        .files(&PlatformFiles)
        .record_attempt(&mut lock, prepared(9), &KeyProtectionCharter::mint())
        .err();

    assert_eq!(
        refused,
        Some(StoreError::KeyFile(KeyFileError::AttemptListFull))
    );
    assert_eq!(profile.read(".t1-attempts"), before);
}
