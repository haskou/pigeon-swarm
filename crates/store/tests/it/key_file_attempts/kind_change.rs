// SPDX-License-Identifier: AGPL-3.0-only
//! The kind change away from T1 lists the old name as a superseded live name (ADR 0008 section 2.10).

use super::support::fixtures::{
    NO_STEP, NONE, Profile, SUPERSEDED, entries, list_path, name, t1_locator_bytes,
    t1_locator_path, t1_locator_payload, wrap_of_kind,
};
use super::support::scripted_source::{DELETED, PENDING, ScriptedSource};
use super::support::steps::{Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{FactorKind, FactorSourceError, KeyLossReason, TemporaryReason};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KindChanged, Locator, PlatformFiles};

/// K1: the old name is recorded only once the new key file is
/// durable: at the record the key file is of the new kind with its locator, and
/// locator-10 is still there.
#[test]
fn a_kind_change_away_from_t1_lists_the_old_name_once_the_new_key_file_is_durable() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let steps = Steps::watching(&profile.database);
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    let changed = profile.files(&steps).change_kind(
        &mut lock,
        &wrap_of_kind(0x02),
        Some(&Locator::new(0x02, vec![1; 8]).unwrap()),
        &source,
        &KeyProtectionCharter::mint(),
    );

    assert_eq!(changed, Ok(KindChanged::Complete));
    assert_eq!(
        *steps.seen_at_record.borrow(),
        [(Some((0x02, Some(0x02))), true)]
    );
    assert_eq!(
        steps.order(),
        [
            Step::OtherLocatorWrite,
            Step::KeyFileWrite,
            Step::Superseded,
            Step::T1LocatorRemove,
            Step::Retire
        ]
    );
}

/// K2: the old item goes through the clean-up, asked once with the
/// exact name; then nothing of T1 is left.
#[test]
fn a_kind_change_away_from_t1_removes_the_old_item_through_the_clean_up() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let source = ScriptedSource::answering(&[DELETED]);

    assert_eq!(
        profile.change_to_t2(&PlatformFiles, &source),
        Ok(KindChanged::Complete)
    );

    assert_eq!(source.asked(), [name(1).bytes()]);
    assert!(!list_path(&profile.database).exists());
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(profile.kind(), 0x20);
}

/// K3: a removal that does not retire the record (each temporary
/// class, each key-loss class, `AbsentPending`) keeps the old name listed with
/// `0x02`, and the change still answers `Ok`.
#[test]
fn a_kind_change_away_from_t1_whose_removal_does_not_retire_keeps_the_name() {
    let mut answers = vec![
        PENDING,
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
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
        answers.push(Err(FactorSourceError::Temporary(reason)));
    }
    for answer in answers {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[answer]);

        assert_eq!(
            profile.change_to_t2(&PlatformFiles, &source),
            Ok(KindChanged::OldFactorKept),
            "{answer:?}"
        );

        assert_eq!(
            entries(&profile.database),
            [(SUPERSEDED, name(1).bytes().to_vec())],
            "{answer:?}"
        );
        assert_eq!(profile.kind(), 0x20, "the new kind opens");
        assert!(profile.read(".locator-10").is_none());
    }
}

/// K4: away from T1, a source of another kind, a
/// full list without the old name, a malformed list and a live locator-10 with an
/// empty payload (no name to list) are refused before step 1: no write, the key
/// file, locator-10 and the list byte-equal, the source asked nothing.
#[test]
fn a_kind_change_away_from_t1_refused_before_step_one_writes_nothing() {
    let malformed = vec![1, 2, 1, 0, 1, b'a', 1, 0, 1, b'a'];
    for case in 0..4 {
        let profile = Profile::new();
        profile.t1_profile(1);
        let (source, expected) = match case {
            0 => (
                ScriptedSource::of_kind(FactorKind::WindowsTpm),
                StoreError::KeyFile(KeyFileError::KindMismatch),
            ),
            1 => {
                profile.record(&[2, 3, 4, 5, 6, 7, 8, 9]);
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::AttemptListFull),
                )
            }
            2 => {
                pigeon_test_support::files::write(list_path(&profile.database), &malformed)
                    .unwrap();
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::AttemptListMalformed),
                )
            }
            _ => {
                pigeon_test_support::files::write(t1_locator_path(&profile.database), [1, 0x10])
                    .unwrap();
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::LocatorUnusable),
                )
            }
        };
        let before = (
            profile.read(".rootkey"),
            profile.read(".locator-10"),
            profile.read(".t1-attempts"),
        );
        let steps = Steps::recording();

        assert_eq!(
            profile.change_to_t2(&steps, &source),
            Err(expected),
            "case {case}"
        );

        assert_eq!(steps.order(), NO_STEP, "case {case}: nothing written");
        assert_eq!(source.asked(), NONE, "case {case}");
        assert_eq!(
            (
                profile.read(".rootkey"),
                profile.read(".locator-10"),
                profile.read(".t1-attempts"),
            ),
            before,
            "case {case}"
        );
    }
}

/// K5: a failure of any step after the new key file (the listing, the
/// removal of locator-10, the write of the clean-up; the removal of an old T0
/// locator) is `OldFactorKept`, never an error, and the new kind opens.
#[test]
fn a_kind_change_away_from_t1_never_fails_after_its_key_file() {
    for failing in [Step::Superseded, Step::T1LocatorRemove, Step::Retire] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[DELETED]);

        assert_eq!(
            profile.change_to_t2(&Steps::failing(failing), &source),
            Ok(KindChanged::OldFactorKept),
            "{failing:?}"
        );

        assert_eq!(profile.kind(), 0x20, "{failing:?}");
    }
    let profile = Profile::new();
    profile.profile_of_kind(0x02);
    let source = ScriptedSource::answering(&[]);
    assert_eq!(
        profile.change_to_t2(&Steps::failing(Step::OtherLocatorRemove), &source),
        Ok(KindChanged::OldFactorKept)
    );
    assert_eq!(profile.kind(), 0x20);
    assert!(
        profile.read(".locator-02").is_some(),
        "the old locator is kept"
    );
}

/// K6: stopped after any step, the old T1 name is on the disk: in the
/// list or in locator-10.
#[test]
fn the_old_t1_name_is_on_the_disk_at_every_crash_point() {
    for failing in [
        Step::OtherLocatorWrite,
        Step::KeyFileWrite,
        Step::Superseded,
        Step::T1LocatorRemove,
        Step::Retire,
    ] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[DELETED]);
        let mut lock = profile.lock();

        let _ = profile.files(&Steps::failing(failing)).change_kind(
            &mut lock,
            &wrap_of_kind(0x02),
            Some(&Locator::new(0x02, vec![1; 8]).unwrap()),
            &source,
            &KeyProtectionCharter::mint(),
        );

        let listed = entries(&profile.database)
            .iter()
            .any(|(_, listed)| listed == name(1).bytes());
        let held = t1_locator_payload(&profile.database).as_deref() == Some(name(1).bytes());
        assert!(listed || held, "{failing:?}: the old name is on the disk");
    }
}

/// K7: a kind change between other kinds asks the source nothing, not
/// even its kind, and leaves a stale locator-10 and the list as they were.
#[test]
fn a_kind_change_between_other_kinds_asks_the_source_nothing() {
    let changes: [(u8, u8); 2] = [(0x20, 0x02), (0x02, 0x20)];
    for (from, to) in changes {
        let profile = Profile::new();
        profile.profile_of_kind(from);
        profile.record(&[4]);
        pigeon_test_support::files::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(9)),
        )
        .unwrap();
        let before = (profile.read(".locator-10"), profile.read(".t1-attempts"));
        let source = ScriptedSource::answering(&[]);
        let new_locator = (to != 0x20).then(|| Locator::new(to, vec![to; 8]).unwrap());
        let mut lock = profile.lock();

        assert_eq!(
            profile.files(&PlatformFiles).change_kind(
                &mut lock,
                &wrap_of_kind(to),
                new_locator.as_ref(),
                &source,
                &KeyProtectionCharter::mint()
            ),
            Ok(KindChanged::Complete)
        );

        assert_eq!(source.asked(), NONE);
        assert_eq!(source.kind_asked(), 0);
        assert_eq!(
            (profile.read(".locator-10"), profile.read(".t1-attempts")),
            before
        );
    }
}
