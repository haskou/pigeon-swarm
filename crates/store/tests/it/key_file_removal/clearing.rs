// SPDX-License-Identifier: AGPL-3.0-only
//! The clearing of an incomplete creation (spec section
//! 3.15.7, Remove anyway: a listed `0x01` name is rewritten as `0x02`).
//!
//! A key file is the leftover of a creation only beside its staging database
//! (spec section 3.15.7, "Lifetime"), so every test here whose profile has a key
//! file leaves the staging database beside it first ([`leave_staging`]): each
//! one fails only through the half it is named for.

use super::support::fixtures::{
    ATTEMPT, DELETED, NO_ENTRY, NO_EVENT, Profile, SUPERSEDED, name, t1_locator_bytes,
    unusable_t1_locators,
};
use super::support::log::{Event, Fault, Files, Log};
use super::support::store::{KEY_FILE, Store, T1_LOCATOR, clear, leave_staging};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KEY_FILE_MAX_LEN, PlatformFiles};
use std::io;

/// CL1: the name of a T1 leftover is listed
/// with origin `0x02` once the key file is gone, and only then its locator goes;
/// the clearing has no source to ask.
#[test]
fn clearing_a_t1_leftover_lists_its_name_after_the_key_file_and_then_removes_its_locator() {
    let profile = Profile::t1(1);
    leave_staging(&profile);
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    let mut expected = vec![Event::FileRemove(KEY_FILE)];
    for kind in 2..=5 {
        expected.push(Event::FileRemove(TargetRole::Sibling(
            SiblingFile::Locator(kind),
        )));
    }
    expected.extend([
        Event::FileRemove(TargetRole::Sibling(SiblingFile::ChipAsked)),
        Event::Listing {
            key_file: false,
            t1_locator: true,
        },
        Event::FileRemove(T1_LOCATOR),
        // Last: the staging database proves the key file a leftover until it went.
        Event::FileRemove(TargetRole::Sibling(SiblingFile::Staging)),
        Event::FileRemove(TargetRole::Sibling(SiblingFile::StagingJournal)),
    ]);
    assert_eq!(log.events(), expected);
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);
    assert!(profile.read(".locator-10").is_none());
}

/// The positive half of the proof (spec section 3.15.7, "Lifetime"): a T1 key
/// file beside its staging database is the leftover of a creation, so the
/// clearing removes the key file, its locator and the staging database with its
/// journal, and lists the name of the locator with origin `0x02` for the
/// clean-up of the next creation.
#[test]
fn clearing_beside_a_key_file_and_its_staging_database_removes_both_and_lists_the_t1_name() {
    let profile = Profile::t1(1);
    leave_staging(&profile);

    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));

    for suffix in [".rootkey", ".locator-10", ".creating", ".creating-journal"] {
        assert!(profile.read(suffix).is_none(), "{suffix} is gone");
    }
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);
}

/// CL2 (spec section 3.15.7, Remove anyway: a `0x01` entry that no locator of kind
/// `0x10` names never protected a durable wrap): the live name of a T1 creation
/// whose final drop failed is listed with `0x01`; once the key file is gone the
/// clearing rewrites that entry in place to `0x02`, and only then its locator goes.
#[test]
fn clearing_rewrites_a_listed_attempt_name_as_superseded() {
    let profile = Profile::t1_with_a_live_entry(1);
    leave_staging(&profile);
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    let events = log.events();
    let listing = events.iter().position(|event| {
        *event
            == Event::Listing {
                key_file: false,
                t1_locator: true,
            }
    });
    let locator_removal = events
        .iter()
        .position(|event| *event == Event::FileRemove(T1_LOCATOR));
    assert!(listing.is_some(), "{events:?}");
    assert!(listing < locator_removal, "{events:?}");
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);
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

/// CL4: a name that cannot be listed (a full list, a malformed list,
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

/// CL5: an unusable locator of kind `0x10` in a clearing is not
/// listed and stays byte for byte.
#[test]
fn an_unusable_t1_locator_in_a_clearing_is_not_listed_and_stays() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::of_kind(0x20);
        leave_staging(&profile);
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

/// CL6: beside a database file the clearing lists nothing and
/// removes nothing, also with the staging database of a creation beside it.
#[test]
fn a_clearing_beside_a_database_file_lists_nothing() {
    let profile = Profile::t1(1).with_database();
    leave_staging(&profile);
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::StorageMissingOrPresent)
    );

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// CL7: a key file that cannot be cleared lists nothing and keeps
/// every locator.
#[test]
fn a_key_file_that_cannot_be_cleared_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1);
    leave_staging(&profile);
    profile.write(".locator-02", &[1, 0x02, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(KEY_FILE)]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-02").is_some());
    assert!(
        profile.read(".creating").is_some(),
        "the staging database stays"
    );
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL8: the clean-up after a clearing (the next creation's clean-up) asks
/// the exact listed name once and retires it.
#[test]
fn the_clean_up_after_a_clearing_removes_the_listed_name() {
    let profile = Profile::t1(1);
    leave_staging(&profile);
    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));
    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &store, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(report.retired, 1);
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL9 (amends S12): a clearing keeps every other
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

/// CL10: the listing without a key file refuses a key file that is
/// still there (a removal that answered `Ok` and left the file): nothing is
/// listed and the locator stays.
#[test]
fn the_listing_without_a_key_file_refuses_a_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    leave_staging(&profile);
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

/// CL10 second row: a key file above its cap that is still there is
/// a key file too: `AlreadyExists`, nothing listed, the locator kept.
#[test]
fn the_listing_without_a_key_file_refuses_an_oversized_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    leave_staging(&profile);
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
