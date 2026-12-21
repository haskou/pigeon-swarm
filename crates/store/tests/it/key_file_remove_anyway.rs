// SPDX-License-Identifier: AGPL-3.0-only
//! A confirmed remove-anyway forgets only unanswered `0x01` attempts of another
//! boot (spec section 3.15.7): cases RA1 to RA19 on real files under a real profile lock.
//!
//! The source is a scripted `os-keychain` double: it stands in for the
//! credential store, not for cryptography, records every name it is asked to
//! remove and answers a scripted outcome. The names of the attempts are real T1
//! locators of this boot or of another boot, read against the boot id of the
//! kernel the tests run on, so the boot predicate of the platform is the
//! product's. The wraps of the key files are structurally valid and never
//! opened, as in `tests/it/key_file_attempts.rs`; no Argon2id runs here.
//!
//! The contract tests (module `holder`) and their helpers (module `support`)
//! were written before the rule existed and pin it: they change only when the
//! rule itself changes, and further tests go below.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod faults;
mod holder;
pub(crate) mod support;

use faults::{LoggedWrites, OfAnotherKind, Write};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{ATTEMPT_LIST_MAX_LEN, RemoveAnywayError};
use pigeon_platform::keystore::{
    FactorSourceError, KeyLocator, KeyLossReason, NameBoot, Removal, TemporaryReason,
    boot_of_t1_name,
};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{
    PlatformFiles, ProfileRemoved, RemoveAnywayConfirmation, RemoveAnywayReport,
};
use std::io;
use support::{
    ATTEMPT, ATTEMPT_LIST, DELETED, INTERRUPTED, KEY_FILE, NO_SERVICE, NOTHING, PENDING, Profile,
    SUPERSEDED, Store, T1_LOCATOR, canonical_name, entry, key_file, not_canonical, of_another_boot,
    this_boot_tag,
};

const ABSENT_FINAL: Result<Removal, FactorSourceError> = Ok(Removal::AbsentFinal);

/// No name asked, and no write made.
const NO_NAME: [Vec<u8>; 0] = [];
const NO_WRITE: [Write; 0] = [];

/// The writes a call should make for the one name of its list.
type WritesFor = fn(&KeyLocator) -> Vec<Write>;

/// The answer of a store that is there but cannot act now, for `reason`.
const fn temporary(reason: TemporaryReason) -> Result<Removal, FactorSourceError> {
    Err(FactorSourceError::Temporary(reason))
}

/// The name of an attempt prepared in this boot, checked against the platform
/// predicate.
fn of_this_boot(serial: u8) -> KeyLocator {
    let name = canonical_name(&this_boot_tag(), serial);
    assert_eq!(boot_of_t1_name(&name), NameBoot::ThisBoot, "fixture");
    name
}

/// A T1 profile whose removal left its name listed with origin `0x02`, its store
/// never having answered: the profile files are gone, the name stays.
fn a_removed_profile_with_a_superseded_name(name: &KeyLocator) -> Profile {
    let profile = Profile::t1(name).with_database();
    assert_eq!(
        profile.remove_profile(&Store::answering(&[NO_SERVICE])),
        Ok(ProfileRemoved::T1ItemKept),
        "fixture"
    );
    assert_eq!(profile.entries(), [entry(SUPERSEDED, name)], "fixture");
    profile
}

/// A profile of tier T2 (key file of kind `0x20`, no locator) with its database.
fn a_t2_profile_with_its_database() -> Profile {
    let profile = Profile::new();
    let mut lock = profile.lock();
    profile
        .files(&PlatformFiles)
        .create(
            &mut lock,
            &key_file(0x20),
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    drop(lock);
    profile.with_database()
}

/// RA1 (property "qualifying set narrowed"; the real platform writer behind the
/// `PlatformFiles` override). Two `0x01` attempts of another boot that no locator
/// names, one answered `AbsentPending` and one `Temporary(ServiceUnavailable)`:
/// each is asked once and both go, and the last one takes the file with it.
#[test]
fn a_remove_anyway_drops_an_attempt_of_another_boot_whose_store_does_not_answer() {
    let pending = of_another_boot(1);
    let no_service = of_another_boot(2);
    let profile = Profile::new();
    profile.record(&[&pending, &no_service]);
    let store = Store::answering(&[PENDING, NO_SERVICE]);

    let report = profile.remove_anyway(&PlatformFiles, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            dropped: 2,
            ..NOTHING
        })
    );
    assert_eq!(store.asked(), [pending.bytes(), no_service.bytes()]);
    assert_eq!(store.available_asked(), 0);
    assert_eq!(profile.read(ATTEMPT_LIST), None, "no entry left: no file");
}

/// RA3 (property "boot check removed"). An attempt of this boot may still have a
/// `CreateItem` on its way: under each answer that lets an attempt of another boot
/// go, it is asked once and kept, and the candidate beside it goes.
#[test]
fn a_remove_anyway_keeps_an_attempt_of_this_boot() {
    for answer in [PENDING, NO_SERVICE] {
        let this_boot = of_this_boot(1);
        let candidate = of_another_boot(2);
        let profile = Profile::new();
        profile.record(&[&this_boot, &candidate]);
        let store = Store::answering(&[answer, NO_SERVICE]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        assert_eq!(
            report,
            Ok(RemoveAnywayReport {
                dropped: 1,
                kept_this_boot: 1,
                ..NOTHING
            }),
            "{answer:?}"
        );
        assert_eq!(
            store.asked(),
            [this_boot.bytes(), candidate.bytes()],
            "{answer:?}"
        );
        assert_eq!(store.available_asked(), 0, "{answer:?}");
        assert_eq!(
            profile.entries(),
            [entry(ATTEMPT, &this_boot)],
            "{answer:?}"
        );
    }
}

/// RA4 (property "locator rule skipped"). The live name of a T1 profile whose
/// final drop failed is listed with `0x01` and its key file and locator are
/// there: it is never asked and never dropped, the files stay as they are, and
/// the candidate beside it goes.
#[test]
fn a_remove_anyway_never_drops_the_live_name() {
    let live = of_another_boot(1);
    let candidate = of_another_boot(2);
    let profile = Profile::t1_with_a_live_entry(&live);
    profile.record(&[&candidate]);
    let key_file_before = profile.read(KEY_FILE);
    let locator_before = profile.read(T1_LOCATOR);
    let store = Store::answering(&[NO_SERVICE]);

    let report = profile.remove_anyway(&PlatformFiles, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            dropped: 1,
            kept_named_by_the_locator: 1,
            ..NOTHING
        })
    );
    assert_eq!(store.asked(), [candidate.bytes()]);
    assert_eq!(store.available_asked(), 0);
    assert_eq!(profile.entries(), [entry(ATTEMPT, &live)]);
    assert_eq!(profile.read(KEY_FILE), key_file_before);
    assert_eq!(profile.read(T1_LOCATOR), locator_before);
}

/// RA5 (property "normal retire offer skipped"). A store that answers `Deleted`
/// or `AbsentFinal` retires each entry by the normal rule, whatever its standing
/// (a superseded name, an attempt of this boot, a candidate): one write A with
/// every name, and no drop.
#[test]
fn a_store_that_answers_retires_by_the_normal_rule_and_nothing_is_dropped_anyway() {
    let superseded = of_another_boot(1);
    let this_boot = of_this_boot(2);
    let candidate = of_another_boot(3);
    let profile = a_removed_profile_with_a_superseded_name(&superseded);
    profile.record(&[&this_boot, &candidate]);
    let files = LoggedWrites::real();
    let store = Store::answering(&[DELETED, DELETED, ABSENT_FINAL]);

    let report = profile.remove_anyway(&files, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            retired: 3,
            ..NOTHING
        })
    );
    let names = [superseded.bytes(), this_boot.bytes(), candidate.bytes()];
    assert_eq!(store.asked(), names);
    assert_eq!(store.available_asked(), 0);
    assert_eq!(
        files.writes(),
        [Write::Retire(names.map(<[u8]>::to_vec).to_vec())]
    );
    assert_eq!(profile.read(ATTEMPT_LIST), None);
}

/// RA7 (H1 steps 1 to 3). A malformed list (not canonical, or above the cap), the
/// lock of another database and a source of another kind each refuse the call
/// with nothing asked and the list byte for byte; the lock is checked before the
/// kind, and the kind before the list is read.
#[test]
fn a_remove_anyway_refuses_a_malformed_list_another_lock_and_another_kind_byte_for_byte() {
    for malformed in [vec![1, 0], vec![1; ATTEMPT_LIST_MAX_LEN + 1]] {
        let profile = Profile::new();
        profile.write(ATTEMPT_LIST, &malformed);
        let store = Store::answering(&[]);

        assert_eq!(
            profile.remove_anyway(&PlatformFiles, &store),
            Err(StoreError::KeyFile(KeyFileError::AttemptListMalformed)),
            "{} bytes",
            malformed.len()
        );
        assert_eq!(store.asked(), NO_NAME);
        assert_eq!(profile.read(ATTEMPT_LIST), Some(malformed));
    }

    for list in [None, Some(vec![1, 0])] {
        let profile = Profile::new();
        match &list {
            None => profile.record(&[&of_another_boot(1)]),
            Some(bytes) => profile.write(ATTEMPT_LIST, bytes),
        }
        let before = profile.read(ATTEMPT_LIST);
        let files = profile.files(&PlatformFiles);
        let other = Profile::new();
        let mut lock_of_another_database = other.lock();
        let store = OfAnotherKind(Store::answering(&[]));

        assert_eq!(
            files.remove_anyway(
                &mut lock_of_another_database,
                &store,
                RemoveAnywayConfirmation::confirmed_by_the_user(&KeyProtectionCharter::mint()),
                &KeyProtectionCharter::mint()
            ),
            Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase)),
            "{list:?}"
        );
        drop(lock_of_another_database);
        let mut lock = profile.lock();
        assert_eq!(
            files.remove_anyway(
                &mut lock,
                &store,
                RemoveAnywayConfirmation::confirmed_by_the_user(&KeyProtectionCharter::mint()),
                &KeyProtectionCharter::mint(),
            ),
            Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
            "{list:?}"
        );
        assert!(store.0.asked().is_empty(), "{list:?}");
        assert_eq!(store.0.available_asked(), 0, "{list:?}");
        assert_eq!(profile.read(ATTEMPT_LIST), before, "{list:?}");
    }
}

/// H1 step 3: with no list a call is done at once, asks nothing and writes nothing.
#[test]
fn a_remove_anyway_without_a_list_asks_nothing_and_writes_nothing() {
    let profile = Profile::new();
    let files = LoggedWrites::real();
    let store = Store::answering(&[]);

    assert_eq!(profile.remove_anyway(&files, &store), Ok(NOTHING));

    assert_eq!(store.asked(), NO_NAME);
    assert_eq!(store.available_asked(), 0);
    assert_eq!(files.writes(), NO_WRITE);
    assert_eq!(profile.read(ATTEMPT_LIST), None);
}

/// RA9. A profile removal refused for a pending attempt goes through once a
/// confirmed call dropped it; while a superseded name is left, the removal at that
/// path is still refused after the call.
#[test]
fn a_profile_removal_goes_through_after_the_drop_and_still_waits_for_a_superseded_name() {
    let candidate = of_another_boot(1);
    let profile = a_t2_profile_with_its_database();
    profile.record(&[&candidate]);
    assert_eq!(
        profile.remove_profile(&Store::answering(&[])),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)),
        "fixture: refused before the drop"
    );
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &Store::answering(&[NO_SERVICE])),
        Ok(RemoveAnywayReport {
            dropped: 1,
            ..NOTHING
        })
    );

    assert_eq!(
        profile.remove_profile(&Store::answering(&[])),
        Ok(ProfileRemoved::Complete)
    );
    assert!(!profile.database.exists());
    assert_eq!(profile.read(KEY_FILE), None);

    let superseded = of_another_boot(2);
    let removed = a_removed_profile_with_a_superseded_name(&superseded);
    removed.record(&[&candidate]);
    assert_eq!(
        removed.remove_anyway(&PlatformFiles, &Store::answering(&[NO_SERVICE, NO_SERVICE])),
        Ok(RemoveAnywayReport {
            dropped: 1,
            kept_superseded: 1,
            ..NOTHING
        })
    );

    assert_eq!(
        removed.remove_profile(&Store::answering(&[])),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
    assert_eq!(removed.entries(), [entry(SUPERSEDED, &superseded)]);
}

/// RA10 (property "write B before A, without A, or after a failed A"). Write A
/// comes first: when it fails, write B is not made and the list stays byte for
/// byte; when write B fails, write A stands and the entry to drop is kept; when
/// both go, A then B.
#[test]
fn a_failed_final_write_keeps_every_entry() {
    let deleted = of_another_boot(1);
    let candidate = of_another_boot(2);
    let retire = Write::Retire(vec![deleted.bytes().to_vec()]);
    let drop = Write::Drop(vec![candidate.bytes().to_vec()]);

    let profile = Profile::new();
    profile.record(&[&deleted, &candidate]);
    let before = profile.read(ATTEMPT_LIST);
    let files = LoggedWrites::failing(true, None);
    assert_eq!(
        profile.remove_anyway(&files, &Store::answering(&[DELETED, NO_SERVICE])),
        Err(StoreError::Io(io::ErrorKind::Other))
    );
    assert_eq!(files.writes(), std::slice::from_ref(&retire));
    assert_eq!(profile.read(ATTEMPT_LIST), before, "write A failed");

    let profile = Profile::new();
    profile.record(&[&deleted, &candidate]);
    let files = LoggedWrites::failing(false, Some(RemoveAnywayError::Io(io::ErrorKind::Other)));
    assert_eq!(
        profile.remove_anyway(&files, &Store::answering(&[DELETED, NO_SERVICE])),
        Err(StoreError::Io(io::ErrorKind::Other))
    );
    assert_eq!(files.writes(), [retire.clone(), drop.clone()]);
    assert_eq!(
        profile.entries(),
        [entry(ATTEMPT, &candidate)],
        "write B failed"
    );

    let profile = Profile::new();
    profile.record(&[&deleted, &candidate]);
    let files = LoggedWrites::real();
    assert_eq!(
        profile.remove_anyway(&files, &Store::answering(&[DELETED, NO_SERVICE])),
        Ok(RemoveAnywayReport {
            retired: 1,
            dropped: 1,
            ..NOTHING
        })
    );
    assert_eq!(files.writes(), [retire, drop]);
    assert_eq!(profile.read(ATTEMPT_LIST), None);
}

/// H1 steps 6 and 7: a write is made only for names it has. A call that retires
/// nothing makes no write A, one that drops nothing makes no write B, and one that
/// does neither writes nothing.
#[test]
fn a_call_makes_only_the_writes_it_has_names_for() {
    let rows: [(Result<Removal, FactorSourceError>, WritesFor); 3] = [
        (DELETED, |name| {
            vec![Write::Retire(vec![name.bytes().to_vec()])]
        }),
        (NO_SERVICE, |name| {
            vec![Write::Drop(vec![name.bytes().to_vec()])]
        }),
        (temporary(TemporaryReason::StoreLocked), |_| Vec::new()),
    ];
    for (answer, expected) in rows {
        let attempt = of_another_boot(1);
        let profile = Profile::new();
        profile.record(&[&attempt]);
        let files = LoggedWrites::failing(false, None);

        let report = profile.remove_anyway(&files, &Store::answering(&[answer]));

        assert!(report.is_ok(), "{answer:?}: {report:?}");
        assert_eq!(files.writes(), expected(&attempt), "{answer:?}");
    }
}

/// The error of a refused write B, by its class (no new
/// error): a malformed list is the list's error, an I/O failure keeps its kind,
/// and a refusal the store's own read rules out is `InvalidInput`. The entry to
/// drop stays each time.
#[test]
fn a_refused_drop_answers_the_store_error_of_its_class() {
    let rows = [
        (
            RemoveAnywayError::Malformed,
            StoreError::KeyFile(KeyFileError::AttemptListMalformed),
        ),
        (
            RemoveAnywayError::WrongTarget,
            StoreError::Io(io::ErrorKind::InvalidInput),
        ),
        (
            RemoveAnywayError::Superseded,
            StoreError::Io(io::ErrorKind::InvalidInput),
        ),
        (
            RemoveAnywayError::NotListed,
            StoreError::Io(io::ErrorKind::InvalidInput),
        ),
        (
            RemoveAnywayError::Io(io::ErrorKind::PermissionDenied),
            StoreError::Io(io::ErrorKind::PermissionDenied),
        ),
    ];
    for (refusal, expected) in rows {
        let candidate = of_another_boot(1);
        let profile = Profile::new();
        profile.record(&[&candidate]);
        let files = LoggedWrites::failing(false, Some(refusal));

        let result = profile.remove_anyway(&files, &Store::answering(&[NO_SERVICE]));

        assert_eq!(result, Err(expected), "{refusal:?}");
        assert_eq!(
            profile.entries(),
            [entry(ATTEMPT, &candidate)],
            "{refusal:?}"
        );
    }
}

/// RA11 (an adapter fault has no own path). A candidate whose store
/// answers `Temporary(AdapterFault)` is kept and counted apart, call after call;
/// the candidate beside it goes, and the profile removal at that path stays
/// refused while the entry is there.
#[test]
fn a_deterministic_adapter_fault_entry_follows_the_holder_ruling() {
    let faulty = of_another_boot(1);
    let candidate = of_another_boot(2);
    let profile = Profile::new();
    profile.record(&[&faulty, &candidate]);
    let adapter_fault = temporary(TemporaryReason::AdapterFault);

    let first = Store::answering(&[adapter_fault, NO_SERVICE]);
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &first),
        Ok(RemoveAnywayReport {
            dropped: 1,
            kept_adapter_fault: 1,
            ..NOTHING
        })
    );
    assert_eq!(first.asked(), [faulty.bytes(), candidate.bytes()]);

    let again = Store::answering(&[adapter_fault]);
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &again),
        Ok(RemoveAnywayReport {
            kept_adapter_fault: 1,
            ..NOTHING
        })
    );
    assert_eq!(again.asked(), [faulty.bytes()]);
    assert_eq!(profile.entries(), [entry(ATTEMPT, &faulty)]);
    assert_eq!(
        profile.remove_profile(&Store::answering(&[])),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
}

/// RA19 (spec section 3.15.5, Bounds). A candidate whose store was reached and
/// did not finish (`Temporary(ServiceInterrupted)`: a stall or an owner that
/// left) is kept as answering, with the list byte for byte, since that store may
/// hold its item; the next confirmed call, whose store deletes it, retires it.
#[test]
fn an_interrupted_store_keeps_the_attempt_and_the_next_call_retires_it() {
    let candidate = of_another_boot(1);
    let profile = Profile::new();
    profile.record(&[&candidate]);
    let list_before = profile.read(ATTEMPT_LIST);

    let interrupted = Store::answering(&[INTERRUPTED]);
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &interrupted),
        Ok(RemoveAnywayReport {
            kept_answering: 1,
            ..NOTHING
        })
    );
    assert_eq!(interrupted.asked(), [candidate.bytes()]);
    assert_eq!(profile.read(ATTEMPT_LIST), list_before, "byte for byte");

    let answering = Store::answering(&[DELETED]);
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &answering),
        Ok(RemoveAnywayReport {
            retired: 1,
            ..NOTHING
        })
    );
    assert_eq!(answering.asked(), [candidate.bytes()]);
    assert_eq!(profile.read(ATTEMPT_LIST), None, "no entry left: no file");
}

/// RA13 (property "stop at the first error"; the bound of H1: at most 8 entries,
/// one ask each). A full list whose store fails on every other entry: each entry
/// is asked exactly once, in list order, the call goes past every error, and the
/// candidates go. The scripted store has one answer per entry, so a retry fails.
#[test]
fn a_store_that_never_answers_is_asked_once_per_entry_and_the_call_goes_on() {
    let names: Vec<KeyLocator> = (1..=8).map(of_another_boot).collect();
    let profile = Profile::new();
    profile.record(&names.iter().collect::<Vec<_>>());
    let store = Store::answering(&[
        NO_SERVICE,
        temporary(TemporaryReason::StoreLocked),
        NO_SERVICE,
        temporary(TemporaryReason::Unclassified),
        PENDING,
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        NO_SERVICE,
        temporary(TemporaryReason::Busy),
    ]);

    let report = profile.remove_anyway(&PlatformFiles, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            dropped: 4,
            kept_answering: 4,
            ..NOTHING
        })
    );
    assert_eq!(
        store.asked(),
        names.iter().map(KeyLocator::bytes).collect::<Vec<_>>()
    );
    assert_eq!(store.available_asked(), 0);
    let kept: Vec<_> = [1, 3, 5, 7]
        .map(|index| entry(ATTEMPT, &names[index]))
        .to_vec();
    assert_eq!(profile.entries(), kept);
}

/// RA18 (the preview of a call). The preview counts the entries that stand as
/// candidates, by the rule of the call: a superseded name, an attempt of this
/// boot, one of an unknown boot and one the locator holds are not counted. It
/// asks no store (it takes none), writes nothing, and refuses as the call does.
#[test]
fn the_preview_counts_the_candidates_and_writes_nothing() {
    let superseded = of_another_boot(1);
    let this_boot = of_this_boot(2);
    let unknown = not_canonical(3);
    let first = of_another_boot(4);
    let second = of_another_boot(5);
    let profile = a_removed_profile_with_a_superseded_name(&superseded);
    profile.record(&[&this_boot, &unknown, &first, &second]);
    let before = profile.read(ATTEMPT_LIST);
    let files = LoggedWrites::real();
    let mut lock = profile.lock();

    assert_eq!(
        profile
            .files(&files)
            .remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint()),
        Ok(2)
    );

    assert_eq!(files.writes(), NO_WRITE);
    assert_eq!(profile.read(ATTEMPT_LIST), before);
    drop(lock);
    assert_eq!(
        profile.remove_anyway(&PlatformFiles, &Store::answering(&[NO_SERVICE; 5])),
        Ok(RemoveAnywayReport {
            dropped: 2,
            kept_this_boot: 1,
            kept_unknown_boot: 1,
            kept_superseded: 1,
            ..NOTHING
        }),
        "the call drops what the preview counted"
    );

    let held = of_another_boot(1);
    let profile = Profile::t1_with_a_live_entry(&held);
    profile.record(&[&of_another_boot(2)]);
    profile.remove_file(KEY_FILE);
    let mut lock = profile.lock();
    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint()),
        Ok(1),
        "the name the locator holds"
    );
    drop(lock);

    let empty = Profile::new();
    let mut lock = empty.lock();
    assert_eq!(
        empty
            .files(&PlatformFiles)
            .remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint()),
        Ok(0)
    );
}

/// RA18, the refusals of the preview: the lock of another database, a malformed
/// list and an unusable locator of kind `0x10`, each with the files byte for byte.
#[test]
fn the_preview_refuses_what_the_call_refuses() {
    let profile = Profile::new();
    profile.record(&[&of_another_boot(1)]);
    let other = Profile::new();
    let mut lock_of_another_database = other.lock();
    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_anyway_preview(&mut lock_of_another_database, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    profile.write(T1_LOCATOR, &[1, 0x10]);
    let before = (profile.read(ATTEMPT_LIST), profile.read(T1_LOCATOR));
    let mut lock = profile.lock();
    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
    assert_eq!(
        (profile.read(ATTEMPT_LIST), profile.read(T1_LOCATOR)),
        before
    );

    profile.write(ATTEMPT_LIST, &[1, 0]);
    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::AttemptListMalformed))
    );
    assert_eq!(profile.read(ATTEMPT_LIST), Some(vec![1, 0]));
}
