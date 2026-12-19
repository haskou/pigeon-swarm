// SPDX-License-Identifier: AGPL-3.0-only
//! The stale step: a T1 locator without a key file is listed before a record or a creation writes.

use super::support::fixtures::{
    ATTEMPT, NO_STEP, Profile, SUPERSEDED, entries, key_file, list_path, listed, name, prepared,
    t1_locator_bytes, t1_locator_path, t1_locator_payload,
};
use super::support::steps::{Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{LOCATOR_MAX_LEN, PlatformFiles};
use std::io;

/// The unusable locator files of kind `0x10`.
fn unusable_t1_locators() -> Vec<Vec<u8>> {
    let mut oversized = vec![1, 0x10];
    oversized.resize(LOCATOR_MAX_LEN + 1, 7);
    vec![
        oversized,
        vec![2, 0x10, 1, 2, 3],
        vec![1, 0x01, 1, 2, 3],
        vec![1, 0x10],
        Vec::new(),
        b"left by a crash".to_vec(),
    ]
}

/// A1: a record over a stale locator of kind `0x10` with no
/// key file lists its name with origin `0x02` first, and leaves its file.
#[test]
fn a_record_over_a_stale_t1_locator_without_a_key_file_lists_it_first() {
    let profile = Profile::new();
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let steps = Steps::recording();
    let mut lock = profile.lock();

    drop(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .unwrap(),
    );

    assert_eq!(steps.order(), [Step::Superseded, Step::Record]);
    assert_eq!(
        entries(&profile.database),
        [
            (SUPERSEDED, name(0).bytes().to_vec()),
            (ATTEMPT, name(1).bytes().to_vec())
        ]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(0).bytes())
    );
}

/// A2: a record over an unusable stale locator of kind
/// `0x10` writes nothing and mints no attempt.
#[test]
fn a_record_over_an_unusable_stale_t1_locator_writes_nothing() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::new();
        pigeon_test_support::files::write(t1_locator_path(&profile.database), &unusable).unwrap();
        let steps = Steps::recording();
        let mut lock = profile.lock();
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
                .err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{shown:?}"
        );

        assert_eq!(steps.order(), NO_STEP, "{shown:?}");
        assert!(!list_path(&profile.database).exists(), "{shown:?}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(unusable.clone()),
            "{shown:?}"
        );
    }
}

/// A3: a record whose stale name cannot be listed (a full list, a
/// malformed list, a failed write) writes nothing and mints no attempt.
#[test]
fn a_record_whose_stale_name_cannot_be_listed_writes_nothing() {
    for case in 0..3 {
        let profile = Profile::new();
        let expected = match case {
            0 => {
                profile.record(&[2, 3, 4, 5, 6, 7, 8, 9]);
                StoreError::KeyFile(KeyFileError::AttemptListFull)
            }
            1 => {
                pigeon_test_support::files::write(list_path(&profile.database), [1, 0]).unwrap();
                StoreError::KeyFile(KeyFileError::AttemptListMalformed)
            }
            _ => StoreError::Io(io::ErrorKind::Other),
        };
        pigeon_test_support::files::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(0)),
        )
        .unwrap();
        let steps = if case == 2 {
            Steps::failing(Step::Superseded)
        } else {
            Steps::recording()
        };
        let before = profile.read(".t1-attempts");
        let mut lock = profile.lock();

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
                .err(),
            Some(expected),
            "case {case}"
        );

        assert!(!steps.order().contains(&Step::Record), "case {case}");
        assert_eq!(profile.read(".t1-attempts"), before, "case {case}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(t1_locator_bytes(&name(0))),
            "case {case}"
        );
    }
}

/// A4: with seven entries and a stale name, the name is listed as the eighth and
/// the attempt is then refused: no name is lost.
#[test]
fn a_record_with_seven_entries_and_a_stale_name_lists_it_and_refuses_the_attempt() {
    let profile = Profile::new();
    profile.record(&[2, 3, 4, 5, 6, 7, 8]);
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let mut lock = profile.lock();

    assert_eq!(
        profile
            .files(&PlatformFiles)
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .err(),
        Some(StoreError::KeyFile(KeyFileError::AttemptListFull))
    );

    let listed = entries(&profile.database);
    assert_eq!(listed.len(), 8);
    assert_eq!(listed[7], (SUPERSEDED, name(0).bytes().to_vec()));
    assert!(!listed.iter().any(|(_, entry)| entry == name(1).bytes()));
}

/// A5: a T1 creation over a stale locator the record listed writes the list once
/// for it, overwrites the locator, and leaves the stale name listed. The stale step
/// of the creation hands the name to the writer again (spec section 3.15.7, Remove
/// anyway: every listing goes to the writer), which finds it listed with `0x02` and
/// writes nothing.
#[test]
fn a_t1_creation_over_a_listed_stale_locator_writes_the_list_once() {
    let profile = Profile::new();
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();

    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    files
        .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Superseded,
            Step::Record,
            Step::Superseded,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(0).bytes().to_vec())]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
}

/// A6: a stale locator that appeared after the record is listed by
/// the T1 creation before it writes; a listing that fails writes nothing and
/// keeps the attempt listed.
#[test]
fn a_t1_creation_whose_stale_locator_appeared_after_the_record_lists_it_before_it_writes() {
    let profile = Profile::new();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();

    files
        .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::Superseded,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(0).bytes().to_vec())]
    );
    drop(lock);

    let profile = Profile::new();
    let steps = Steps::failing(Step::Superseded);
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint()),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert_eq!(
        profile.read(".locator-10"),
        Some(t1_locator_bytes(&name(0)))
    );
    assert!(profile.read(".rootkey").is_none());
}

/// A7: a record on a profile of another
/// kind whose locator of kind `0x10` is unusable writes nothing, so no T1 item is
/// made over it.
#[test]
fn a_record_on_a_profile_of_another_kind_with_an_unusable_t1_locator_writes_nothing() {
    for kind in [0x20, 0x01] {
        let profile = Profile::new();
        profile.profile_of_kind(kind);
        pigeon_test_support::files::write(t1_locator_path(&profile.database), b"left by a crash")
            .unwrap();
        let steps = Steps::recording();
        let mut lock = profile.lock();

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
                .err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{kind:#04x}"
        );

        assert_eq!(steps.order(), NO_STEP, "{kind:#04x}");
        assert!(!list_path(&profile.database).exists(), "{kind:#04x}");
    }
}

/// A8: under a key file of another kind the record only reads the
/// locator of kind `0x10`: a stray that decodes is not listed (no listing without
/// an unlock token) and stays for the stray path of the next unlock.
#[test]
fn a_record_on_a_profile_of_another_kind_lists_no_stale_name() {
    let profile = Profile::new();
    profile.profile_of_kind(0x20);
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(7)),
    )
    .unwrap();
    let steps = Steps::recording();
    let mut lock = profile.lock();

    drop(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .unwrap(),
    );

    assert_eq!(steps.order(), [Step::Record]);
    assert_eq!(
        entries(&profile.database),
        [(ATTEMPT, name(1).bytes().to_vec())]
    );
    assert_eq!(
        profile.read(".locator-10"),
        Some(t1_locator_bytes(&name(7)))
    );
}

/// A9: a record whose key file cannot be read writes nothing and mints no
/// attempt.
#[test]
fn a_record_whose_key_file_cannot_be_read_writes_nothing() {
    let profile = Profile::new();
    profile.profile_of_kind(0x20);
    let steps = Steps {
        key_file_reads_fail: true,
        ..Steps::recording()
    };
    let mut lock = profile.lock();

    assert_eq!(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .err(),
        Some(StoreError::Io(io::ErrorKind::Other))
    );

    assert_eq!(steps.order(), NO_STEP);
    assert!(!list_path(&profile.database).exists());
}
