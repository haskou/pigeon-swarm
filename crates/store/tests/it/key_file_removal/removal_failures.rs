// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile when a file, the listing or a crash interrupts it, and the pending attempts.

use super::support::fixtures::{
    ATTEMPT, DELETED, NO_ENTRY, NO_EVENT, NO_NAME, Profile, STALLED, SUPERSEDED, name, prepared,
    t1_locator_bytes,
};
use super::support::log::{Event, Fault, Files, Log};
use super::support::store::{KEY_FILE, Store, T1_LOCATOR, remove};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::TargetRole;
use pigeon_platform::keystore::{Availability, TemporaryReason};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{PlatformFiles, ProfileRemoved};
use std::io;

/// R11: a database file that cannot go keeps the key file and every
/// locator; nothing is listed and the item is not asked for.
#[test]
fn a_failed_database_file_removal_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1).with_database();
    profile.write(".locator-02", &[1, 0x02, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(TargetRole::Database)]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert_eq!(store.removed(), NO_NAME);
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-02").is_some());
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// R12: a key file that cannot go keeps
/// every locator; nothing is listed and the item is not asked for.
#[test]
fn a_failed_key_file_removal_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1).with_database();
    profile.write(".locator-02", &[1, 0x02, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(KEY_FILE)]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert_eq!(store.removed(), NO_NAME);
    assert!(!profile.database.exists());
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-02").is_some());
}

/// R13: a name that cannot be listed keeps its locator, the item is
/// not asked for, and the outcome reports the kept item.
#[test]
fn a_name_that_cannot_be_listed_keeps_its_locator_and_reports_the_kept_item() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Listing]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::T1ItemKept)
    );

    assert_eq!(store.removed(), NO_NAME);
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert_eq!(profile.entries(), NO_ENTRY);
    assert!(profile.read(".rootkey").is_none());
}

/// R14: a listed name whose locator file cannot go still has its item removed and
/// retired; the locator file, which names a removed item, is what is kept.
#[test]
fn a_listed_name_whose_locator_cannot_go_still_has_its_item_removed() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(T1_LOCATOR)]);
    let store = Store::present(&log, &[DELETED]);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::LocatorKept)
    );

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(profile.entries(), NO_ENTRY, "retired");
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}

/// R15 (pins the profile-removal residual of ADR 0008 section 3): a crash after every
/// step of a removal (r0 to r6: none of the later mutations lands)
/// leaves the name in the locator of kind `0x10` or on the list, unless the item
/// was removed and retired.
#[test]
fn the_name_is_on_the_disk_at_every_crash_point_of_a_removal() {
    // The live drop, four database files, the key file, four hardware locators,
    // the mark of a question to the chip, the listing, the locator of kind 0x10
    // and the final retire.
    const MUTATIONS: usize = 14;
    for stop in 0..=MUTATIONS {
        let profile = Profile::t1_with_a_live_entry(1).with_database();
        let log = Log::default();
        let files = Files::stopping_after(&profile, &log, stop);
        let store = Store::present(&log, &[DELETED]);

        let removed = remove(&profile, &files, &store);

        let on_the_disk = profile.t1_locator_payload() == Some(name(1))
            || profile
                .entries()
                .iter()
                .any(|(_, listed)| *listed == name(1));
        let gone = stop == MUTATIONS && store.removed() == [name(1)];
        assert!(on_the_disk || gone, "stop {stop}: {removed:?}");
        assert_eq!(
            removed == Ok(ProfileRemoved::Complete),
            stop == MUTATIONS,
            "stop {stop}"
        );
    }
}

/// R16 (pins the profile-removal residual of ADR 0008 section 3): a name a removal
/// kept is removed by
/// the clean-up of the next T1 creation at that path, which asks the exact name
/// once; the list then holds the new attempt only.
#[test]
fn a_name_kept_by_a_removal_is_removed_by_the_next_t1_creation_at_that_path() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let stalled = Store::present(&log, &[STALLED]);
    assert_eq!(
        remove(&profile, &PlatformFiles, &stalled),
        Ok(ProfileRemoved::T1ItemKept)
    );
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);

    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let report = files
        .clean_up_attempts(&mut lock, &store, &KeyProtectionCharter::mint())
        .unwrap();
    drop(
        files
            .record_attempt(&mut lock, prepared(2), &KeyProtectionCharter::mint())
            .unwrap(),
    );

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(report.retired, 1);
    assert_eq!(profile.entries(), [(ATTEMPT, name(2))]);
}

/// R17 (extends S11): a pending attempt
/// refuses the removal before the store is asked, also beside a canonical
/// locator of kind `0x10`, and nothing is written.
#[test]
fn a_pending_attempt_refuses_the_removal_with_nothing_asked_or_written() {
    let profile = Profile::of_kind(0x20).with_database();
    profile.write(".locator-10", &t1_locator_bytes(7));
    profile.record(&[1]);
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );

    assert_eq!(store.available_asked(), 0);
    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// R18: the live entry of a T1 profile (crash point c4) is dropped
/// only after the store answered: `Temporary` leaves the list byte-equal, and a
/// present store lets the removal drop it, list the name again with origin
/// `0x02`, and remove the item.
#[test]
fn a_live_entry_is_dropped_only_after_the_store_answered() {
    let profile = Profile::t1_with_a_live_entry(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let locked = Store::answering(
        &log,
        Availability::Temporary(TemporaryReason::StoreLocked),
        &[],
    );
    assert_eq!(
        remove(&profile, &files, &locked),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
    assert_eq!(log.events(), [Event::Available]);
    assert_eq!(profile.snapshot(), before);

    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[DELETED]).watching(&profile);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::Complete)
    );
    assert_eq!(
        log.events()[..2],
        [Event::Available, Event::Retire(vec![name(1)])]
    );
    assert_eq!(
        store.seen_at_remove.lock().unwrap().clone(),
        [vec![(SUPERSEDED, name(1))]]
    );
    assert_eq!(profile.entries(), NO_ENTRY);
}
