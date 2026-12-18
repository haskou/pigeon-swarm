// SPDX-License-Identifier: AGPL-3.0-only
//! The kind change onto T1: the stale stray is listed before anything is written.

use super::support::fixtures::{
    NONE, Profile, SUPERSEDED, entries, list_path, listed, name, prepared, t1_locator_bytes,
    t1_locator_path, t1_locator_payload,
};
use super::support::real_rewrap::{MemoryKeychain, real_t2_key_file, rewrap_token};
use super::support::scripted_source::ScriptedSource;
use super::support::steps::{SecondKeyFileRead, Step, Steps};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KindChanged, PlatformFiles};
use std::io;

/// K8 (S4): a move onto T1 over a stale locator-10 lists that
/// stale name first, then writes locator-10 and the key file, then drops its own
/// entry.
#[test]
fn a_kind_change_onto_t1_lists_the_stale_stray_before_it_writes() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    pigeon_test_support::files::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(7)),
    )
    .unwrap();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Ok(KindChanged::Complete)
    );

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::Superseded,
            Step::LocatorWrite,
            Step::KeyFileWrite,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(7).bytes().to_vec())]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
    assert_eq!(profile.kind(), 0x10);
}

/// K9 (S4): a stale locator-10 that cannot be listed (a full list, a
/// malformed list, a record that fails) stops the move with nothing written: the
/// key file and the stale file byte-equal, the attempt still listed. Unusable
/// stale bytes do not reach the move: the record refuses them first (case A7).
#[test]
fn a_kind_change_onto_t1_whose_stale_stray_cannot_be_listed_writes_nothing() {
    let key_file = real_t2_key_file();
    for case in 1..4 {
        let profile = Profile::new();
        profile.t2_profile_with(&key_file);
        let stale = t1_locator_bytes(&name(7));
        pigeon_test_support::files::write(t1_locator_path(&profile.database), &stale).unwrap();
        if case == 1 {
            // Seven other names, never the stale name 7: a listed `0x01` name is
            // rewritten to `0x02` in place, also in a full list (ADR 0008 2.10).
            profile.record(&[2, 3, 4, 5, 6, 8, 9]);
        }
        let steps = if case == 3 {
            Steps::failing(Step::Superseded)
        } else {
            Steps::recording()
        };
        let files = profile.files(&steps);
        let mut lock = profile.lock();
        let attempt = files
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .unwrap();
        let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
        if case == 2 {
            pigeon_test_support::files::write(list_path(&profile.database), [1, 1, 9]).unwrap();
        }
        let before = (profile.read(".rootkey"), profile.read(".t1-attempts"));
        let expected = match case {
            1 => StoreError::KeyFile(KeyFileError::AttemptListFull),
            2 => StoreError::KeyFile(KeyFileError::AttemptListMalformed),
            _ => StoreError::Io(io::ErrorKind::Other),
        };

        assert_eq!(
            files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
            Err(expected),
            "case {case}"
        );

        assert!(steps.writes().is_empty(), "case {case}: nothing written");
        assert_eq!(
            (profile.read(".rootkey"), profile.read(".t1-attempts")),
            before,
            "case {case}"
        );
        assert_eq!(profile.read(".locator-10"), Some(stale), "case {case}");
        if case != 2 {
            assert!(listed(&profile.database).contains(&name(1).bytes().to_vec()));
        }
    }
}

/// K10 (S4): an attempt whose entry was retired meanwhile writes
/// nothing.
#[test]
fn a_kind_change_onto_t1_whose_attempt_was_retired_writes_nothing() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    pigeon_test_support::files::remove_file(list_path(&profile.database)).unwrap();
    let before = profile.read(".rootkey");

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::AttemptNotListed))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
}

/// K11 (S4): the entry of the attempt is dropped only after the key
/// file; a failed key-file write keeps it.
#[test]
fn a_kind_change_onto_t1_drops_its_entry_only_after_the_key_file() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let steps = Steps::failing(Step::KeyFileWrite);
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);

    assert!(
        files
            .change_kind_to_t1(token, &KeyProtectionCharter::mint())
            .is_err()
    );

    assert!(!steps.order().contains(&Step::Retire));
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert_eq!(profile.kind(), 0x20, "the old kind still opens");
}

/// K12 (S4): a move onto T1 from T1 is refused (the same kind is a
/// re-wrap), with nothing written, before the binding is compared.
#[test]
fn a_kind_change_onto_t1_from_t1_is_refused() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let key_file = real_t2_key_file();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(2), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(2), attempt);
    let before = (profile.read(".rootkey"), profile.read(".locator-10"));

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(
        (profile.read(".rootkey"), profile.read(".locator-10")),
        before
    );
    assert_eq!(listed(&profile.database), [name(2).bytes()]);
}

// K13 (a wrap of another kind than `0x10`) has no case over a real token: the
// token's wrap is of kind `0x10` by construction, so
// the type rules it out; `check_pair` stays in `change_kind_to_t1` as defence.

/// K14 (S4): an attempt that holds the lock of another database is refused before
/// any file operation of this one, before the binding is compared.
#[test]
fn a_kind_change_onto_t1_refuses_the_lock_of_another_database_before_any_io() {
    let one = Profile::new();
    let two = Profile::new();
    let key_file = real_t2_key_file();
    two.t2_profile_with(&key_file);
    let mut lock_of_one = one.lock();
    let attempt = one
        .files(&PlatformFiles)
        .record_attempt(&mut lock_of_one, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let steps = Steps::recording();
    let before = two.read(".rootkey");

    assert_eq!(
        two.files(&steps)
            .change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    assert_eq!(steps.calls(), 0, "no read, write or remove");
    assert_eq!(two.read(".rootkey"), before);
    assert!(two.read(".locator-10").is_none());
}

/// K15 (S4): the move onto T1 from a T0 key file does not get that far: the
/// token's current wrap is password only, so a T0 key file is
/// never the one it was checked against, and the binding refuses it with nothing
/// written; the T0 locator stays.
#[test]
fn a_kind_change_onto_t1_from_a_t0_key_file_is_refused_by_the_binding() {
    let profile = Profile::new();
    profile.profile_of_kind(0x01);
    let key_file = real_t2_key_file();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let before = (profile.read(".rootkey"), profile.read(".locator-01"));

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(
        (profile.read(".rootkey"), profile.read(".locator-01")),
        before
    );
    assert_eq!(profile.kind(), 0x01);
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
}

/// K16: the listing re-reads the key file, and a key file that is
/// missing, does not decode or is of kind `0x10` at that read lists nothing: the
/// old locator-10 is kept, and the change, already committed, is `OldFactorKept`.
#[test]
fn the_superseded_listing_refuses_a_key_file_that_is_not_another_kind() {
    let t1_key_file = {
        let profile = Profile::new();
        profile.t1_profile(1);
        profile.read(".rootkey").unwrap()
    };
    for answer in [
        SecondKeyFileRead::NotFound,
        SecondKeyFileRead::Bytes(b"not a key file".to_vec()),
        SecondKeyFileRead::Bytes(t1_key_file),
    ] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[]);
        let steps = Steps::answering_the_second_key_file_read(answer.clone());

        assert_eq!(
            profile.change_to_t2(&steps, &source),
            Ok(KindChanged::OldFactorKept),
            "{answer:?}"
        );

        assert!(
            entries(&profile.database).is_empty(),
            "{answer:?}: nothing listed"
        );
        assert_eq!(
            t1_locator_payload(&profile.database).as_deref(),
            Some(name(1).bytes()),
            "{answer:?}"
        );
        assert_eq!(source.asked(), NONE);
    }
}
