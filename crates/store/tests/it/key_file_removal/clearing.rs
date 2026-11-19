// SPDX-License-Identifier: AGPL-3.0-only
//! The clearing of an incomplete creation (holder 3/7 H4r, 7/7 Q2, 8/7 item 3).

use super::support::fixtures::{
    ATTEMPT, DELETED, NO_ENTRY, NO_EVENT, Profile, SUPERSEDED, name, t1_locator_bytes,
    unusable_t1_locators,
};
use super::support::log::{Event, Fault, Files, Log};
use super::support::store::{KEY_FILE, Store, T1_LOCATOR, clear};
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KEY_FILE_MAX_LEN, PlatformFiles};
use std::io;

/// CL1, mutants q1 and q27 at the clearing: the name of a T1 leftover is listed
/// with origin `0x02` once the key file is gone, and only then its locator goes;
/// the clearing has no source to ask.
#[test]
fn clearing_a_t1_leftover_lists_its_name_after_the_key_file_and_then_removes_its_locator() {
    let profile = Profile::t1(1);
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    let mut expected = vec![
        Event::FileRemove(TargetRole::Sibling(SiblingFile::Staging)),
        Event::FileRemove(TargetRole::Sibling(SiblingFile::StagingJournal)),
        Event::FileRemove(KEY_FILE),
    ];
    for kind in 1..=4 {
        expected.push(Event::FileRemove(TargetRole::Sibling(
            SiblingFile::Locator(kind),
        )));
    }
    expected.extend([
        Event::Listing {
            key_file: false,
            t1_locator: true,
        },
        Event::FileRemove(T1_LOCATOR),
    ]);
    assert_eq!(log.events(), expected);
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL2 (8/7 item 3), mutant q34: a name the list already holds is left as it is,
/// origin `0x01` included, with no write of the list; its locator goes.
#[test]
fn clearing_keeps_a_name_already_listed_as_it_is() {
    let profile = Profile::t1_with_a_live_entry(1);
    let list_before = profile.read(".t1-attempts");
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    assert!(!log.listed_anything());
    assert_eq!(profile.read(".t1-attempts"), list_before);
    assert_eq!(profile.entries(), [(ATTEMPT, name(1))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL3: a stale locator of kind `0x10` with no key file is listed and goes.
#[test]
fn clearing_a_stale_t1_locator_without_a_key_file_lists_it() {
    let profile = Profile::new();
    profile.write(".locator-10", &t1_locator_bytes(7));

    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));

    assert_eq!(profile.entries(), [(SUPERSEDED, name(7))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL4 (escape E10): a name that cannot be listed (a full list, a malformed list,
/// a failed write) keeps its locator and the list byte for byte.
#[test]
fn a_clearing_whose_name_cannot_be_listed_keeps_the_locator() {
    for case in 0..3 {
        let profile = Profile::new();
        let mut faults = Vec::new();
        let expected = match case {
            0 => {
                profile.record(&[1, 2, 3, 4, 5, 6, 7, 8]);
                StoreError::KeyFile(KeyFileError::AttemptListFull)
            }
            1 => {
                profile.write(".t1-attempts", &[1, 0]);
                StoreError::KeyFile(KeyFileError::AttemptListMalformed)
            }
            _ => {
                faults.push(Fault::Listing);
                StoreError::Io(io::ErrorKind::Other)
            }
        };
        profile.write(".locator-10", &t1_locator_bytes(9));
        let list_before = profile.read(".t1-attempts");
        let log = Log::default();
        let files = Files::with(&profile, &log, &faults);

        assert_eq!(clear(&profile, &files), Err(expected), "case {case}");

        assert_eq!(profile.read(".t1-attempts"), list_before, "case {case}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(t1_locator_bytes(9)),
            "case {case}"
        );
    }
}

/// CL5 (escape E9): an unusable locator of kind `0x10` in a clearing is not
/// listed and stays byte for byte.
#[test]
fn an_unusable_t1_locator_in_a_clearing_is_not_listed_and_stays() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::of_kind(0x20);
        profile.write(".locator-10", &unusable);
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            clear(&profile, &files),
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{shown:?}"
        );

        assert!(!log.listed_anything(), "{shown:?}");
        assert_eq!(profile.entries(), NO_ENTRY, "{shown:?}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(unusable.clone()),
            "{shown:?}"
        );
    }
}

/// CL6, mutant q18: beside a database file the clearing lists nothing and
/// removes nothing.
#[test]
fn a_clearing_beside_a_database_file_lists_nothing() {
    let profile = Profile::t1(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Err(StoreError::DatabaseFile));

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// CL7, mutant q19: a key file that cannot be cleared lists nothing and keeps
/// every locator.
#[test]
fn a_key_file_that_cannot_be_cleared_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1);
    profile.write(".locator-01", &[1, 0x01, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(KEY_FILE)]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-01").is_some());
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL8: the clean-up after a clearing (the store-level shape of PS-959 P3) asks
/// the exact listed name once and retires it.
#[test]
fn the_clean_up_after_a_clearing_removes_the_listed_name() {
    let profile = Profile::t1(1);
    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));
    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &store)
        .unwrap();

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(report.retired, 1);
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL9 (amends S12 of SL-HOLD-PS967), mutant q17: a clearing keeps every other
/// entry in its order and appends only the `0x02` name.
#[test]
fn a_clearing_keeps_every_other_entry_in_order() {
    let profile = Profile::new();
    profile.record(&[2, 3]);
    profile.write(".locator-10", &t1_locator_bytes(1));

    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));

    assert_eq!(
        profile.entries(),
        [
            (ATTEMPT, name(2)),
            (ATTEMPT, name(3)),
            (SUPERSEDED, name(1))
        ]
    );
}

/// CL10, mutant q26: the listing without a key file refuses a key file that is
/// still there (a removal that answered `Ok` and left the file): nothing is
/// listed and the locator stays.
#[test]
fn the_listing_without_a_key_file_refuses_a_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::KeyFileRemoveLeavesTheFile]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );

    assert!(!log.listed_anything());
    assert_eq!(profile.entries(), NO_ENTRY);
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}

/// CL10 second row, mutant q37: a key file above its cap that is still there is
/// a key file too: `AlreadyExists`, nothing listed, the locator kept.
#[test]
fn the_listing_without_a_key_file_refuses_an_oversized_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    profile.write(".rootkey", &[0; KEY_FILE_MAX_LEN + 1]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::KeyFileRemoveLeavesTheFile]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );

    assert!(!log.listed_anything());
    assert_eq!(profile.entries(), NO_ENTRY);
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}
