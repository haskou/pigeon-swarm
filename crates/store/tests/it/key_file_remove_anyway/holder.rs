// SPDX-License-Identifier: AGPL-3.0-only
//! Contract tests of the remove-anyway rule (spec section 3.15.7; invariants
//! H1, H8 and H9; cases RA2, RA6, RA12, RA14, RA15, RA16 and RA17), written
//! before the rule existed. They change only when the rule itself changes; a
//! test that looks wrong is a question about the spec, not a test to adjust.
//!
//! A confirmed call drops an entry only when four conditions hold together: its
//! origin is `0x01`, its name is of another boot, no locator file of kind `0x10`
//! names it, and the store answered `AbsentPending` or
//! `Temporary(ServiceUnavailable)`. Each test keeps one condition false and the
//! other three true, so it fails through that condition alone; and every call
//! but the refused ones also holds a candidate that meets all four and must go,
//! so a body that keeps every entry fails each test too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::{
    ATTEMPT, ATTEMPT_LIST, DELETED, KEY_FILE, NO_SERVICE, NOTHING, PENDING, Profile, SUPERSEDED,
    Store, T1_LOCATOR, WithoutTheWriter, entry, not_canonical, of_another_boot,
    of_another_boot_with_a_trailing_nul, t2_key_file_bytes,
};
use pigeon_platform::keystore::{
    FactorSourceError, KeyLocator, KeyLossReason, Removal, TemporaryReason,
};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{
    KindChanged, LOCATOR_MAX_LEN, PlatformFiles, ProfileRemoved, RemoveAnywayReport,
};
use std::io;

/// A confirmed call whose store answers neither entry: `superseded`, the one entry
/// a path left as origin `0x02`, is asked once and kept, and `candidate`, recorded
/// beside it, goes. `path` names the case in the messages.
fn a_remove_anyway_keeps_the_superseded_name(
    profile: &Profile,
    superseded: &KeyLocator,
    candidate: &KeyLocator,
    path: &str,
) {
    profile.record(&[candidate]);
    assert_eq!(
        profile.entries(),
        [entry(SUPERSEDED, superseded), entry(ATTEMPT, candidate)],
        "{path}: fixture"
    );
    let store = Store::answering(&[NO_SERVICE, NO_SERVICE]);

    let report = profile.remove_anyway(&PlatformFiles, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            dropped: 1,
            kept_superseded: 1,
            ..NOTHING
        }),
        "{path}"
    );
    assert_eq!(
        store.asked(),
        [superseded.bytes(), candidate.bytes()],
        "{path}"
    );
    assert_eq!(store.available_asked(), 0, "{path}");
    assert_eq!(profile.entries(), [entry(SUPERSEDED, superseded)], "{path}");
}

/// RA2 (property "origin selection removed"; a
/// superseded name is never dropped by remove-anyway). The removal of a T1
/// profile whose store never answered leaves its name appended as `0x02`; under
/// each answer that lets an attempt go, that entry is asked once and kept, and
/// the candidate beside it goes.
#[test]
fn a_remove_anyway_never_drops_a_superseded_name() {
    for answer in [PENDING, NO_SERVICE] {
        let superseded = of_another_boot(1);
        let candidate = of_another_boot(2);
        let profile = Profile::t1(&superseded).with_database();
        assert_eq!(
            profile.remove_profile(&Store::answering(&[NO_SERVICE])),
            Ok(ProfileRemoved::T1ItemKept),
            "fixture"
        );
        profile.record(&[&candidate]);
        let store = Store::answering(&[answer, NO_SERVICE]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        assert_eq!(
            report,
            Ok(RemoveAnywayReport {
                dropped: 1,
                kept_superseded: 1,
                ..NOTHING
            }),
            "{answer:?}"
        );
        assert_eq!(
            store.asked(),
            [superseded.bytes(), candidate.bytes()],
            "{answer:?}"
        );
        assert_eq!(store.available_asked(), 0, "{answer:?}");
        assert_eq!(
            profile.entries(),
            [entry(SUPERSEDED, &superseded)],
            "{answer:?}"
        );
    }
}

/// RA6 (property "origin selection removed"). A T1 creation whose final drop
/// failed leaves its live name as `0x01`; the change away from T1 rewrites that
/// entry to `0x02` in place (platform rule 5), and its store never answered.
/// Under each answer that lets an attempt go, the rewritten entry is asked once
/// and kept, and the candidate after it goes.
#[test]
fn an_attempt_rewritten_as_superseded_stays() {
    for answer in [PENDING, NO_SERVICE] {
        let rewritten = of_another_boot(1);
        let candidate = of_another_boot(2);
        let profile = Profile::t1_with_a_live_entry(&rewritten);
        profile.record(&[&candidate]);
        assert_eq!(
            profile.change_to_t2(&Store::answering(&[NO_SERVICE])),
            Ok(KindChanged::OldFactorKept),
            "fixture"
        );
        assert_eq!(
            profile.entries(),
            [entry(SUPERSEDED, &rewritten), entry(ATTEMPT, &candidate)],
            "fixture: rewritten in place, before the candidate"
        );
        let store = Store::answering(&[answer, NO_SERVICE]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        assert_eq!(
            report,
            Ok(RemoveAnywayReport {
                dropped: 1,
                kept_superseded: 1,
                ..NOTHING
            }),
            "{answer:?}"
        );
        assert_eq!(
            store.asked(),
            [rewritten.bytes(), candidate.bytes()],
            "{answer:?}"
        );
        assert_eq!(store.available_asked(), 0, "{answer:?}");
        assert_eq!(
            profile.entries(),
            [entry(SUPERSEDED, &rewritten)],
            "{answer:?}"
        );
    }
}

/// RA12 (invariant H9: a `0x01` entry that no locator file of kind `0x10` names
/// never protected a durable wrap; property "settle early return restored"). A T1
/// creation whose final drop failed leaves its live
/// name, which protects the durable wrap, as `0x01`. Once its key file is gone
/// that name is `0x02` on each path that removes the key file and the locator:
/// the removal of the profile, the clearing of an incomplete creation, and the
/// stale step of the next creation after a crash right after the key file went.
/// A confirmed remove-anyway whose store never answers then keeps it.
#[test]
fn a_live_name_of_a_failed_final_drop_has_the_ruled_origin_after_a_removal_and_after_a_clearing() {
    let live = of_another_boot(1);
    let candidate = of_another_boot(2);

    let removed = Profile::t1_with_a_live_entry(&live).with_database();
    assert_eq!(
        removed.remove_profile(&Store::answering(&[NO_SERVICE])),
        Ok(ProfileRemoved::T1ItemKept),
        "removal"
    );
    a_remove_anyway_keeps_the_superseded_name(&removed, &live, &candidate, "removal");

    let cleared = Profile::t1_with_a_live_entry(&live);
    // A key file is the leftover of a creation only beside its staging database.
    cleared.write(".creating", b"a half-written database");
    assert_eq!(cleared.clear(), Ok(()), "clearing");
    assert_eq!(cleared.read(T1_LOCATOR), None, "clearing: the locator went");
    a_remove_anyway_keeps_the_superseded_name(&cleared, &live, &candidate, "clearing");

    let new_creation = of_another_boot(3);
    let recreated = Profile::t1_with_a_live_entry(&live);
    recreated.remove_file(KEY_FILE);
    recreated.create_t1(&new_creation);
    assert_eq!(
        recreated.t1_locator_payload(),
        Some(new_creation.bytes().to_vec()),
        "stale step: the new locator names the new item"
    );
    a_remove_anyway_keeps_the_superseded_name(&recreated, &live, &candidate, "stale step");
}

/// RA14 (property "Unknown read as `AnotherBoot`"). A name whose boot the
/// platform cannot tell (no canonical T1 locator, or one byte more than one)
/// keeps every protection of a name of this boot: under each answer that lets
/// an attempt of another boot go, it is asked once and kept; the candidate goes.
#[test]
fn a_name_of_an_unknown_boot_is_never_dropped() {
    let not_canonical = not_canonical(1);
    let trailing_nul = of_another_boot_with_a_trailing_nul(2);
    let candidate = of_another_boot(3);
    let profile = Profile::new();
    profile.record(&[&not_canonical, &trailing_nul, &candidate]);
    let store = Store::answering(&[PENDING, NO_SERVICE, NO_SERVICE]);

    let report = profile.remove_anyway(&PlatformFiles, &store);

    assert_eq!(
        report,
        Ok(RemoveAnywayReport {
            dropped: 1,
            kept_unknown_boot: 2,
            ..NOTHING
        })
    );
    assert_eq!(
        store.asked(),
        [
            not_canonical.bytes(),
            trailing_nul.bytes(),
            candidate.bytes()
        ]
    );
    assert_eq!(store.available_asked(), 0);
    assert_eq!(
        profile.entries(),
        [
            entry(ATTEMPT, &not_canonical),
            entry(ATTEMPT, &trailing_nul)
        ]
    );
}

/// The answer of a store that is not available right now, for `reason`.
const fn temporary(reason: TemporaryReason) -> Result<Removal, FactorSourceError> {
    Err(FactorSourceError::Temporary(reason))
}

/// RA15 (properties "qualifying set widened or narrowed" and "normal retire offer
/// skipped"; H1 step 5). One `0x01` entry of another
/// boot that no locator names, asked once, under every answer of `remove`:
/// `Deleted` and `AbsentFinal` retire it by the normal rule; only `AbsentPending`
/// (no mark of its tag in the answering store) and `ServiceUnavailable` (no
/// store) drop it; `AdapterFault` keeps it apart; every other answer comes from a
/// store that is there and keeps it, `ServiceInterrupted` (reached, did not
/// finish) included, with the list byte for byte.
#[test]
fn only_an_unreachable_store_or_an_absence_elsewhere_lets_an_attempt_go() {
    let retired = RemoveAnywayReport {
        retired: 1,
        ..NOTHING
    };
    let dropped = RemoveAnywayReport {
        dropped: 1,
        ..NOTHING
    };
    let answering = RemoveAnywayReport {
        kept_answering: 1,
        ..NOTHING
    };
    let adapter_fault = RemoveAnywayReport {
        kept_adapter_fault: 1,
        ..NOTHING
    };
    let rows: [(Result<Removal, FactorSourceError>, RemoveAnywayReport); 13] = [
        (Ok(Removal::Deleted), retired),
        (Ok(Removal::AbsentFinal), retired),
        (Ok(Removal::AbsentPending), dropped),
        (temporary(TemporaryReason::ServiceUnavailable), dropped),
        (temporary(TemporaryReason::ServiceInterrupted), answering),
        (temporary(TemporaryReason::AdapterFault), adapter_fault),
        (temporary(TemporaryReason::StoreLocked), answering),
        (temporary(TemporaryReason::Busy), answering),
        (temporary(TemporaryReason::PermissionDenied), answering),
        (temporary(TemporaryReason::WrongAdapter), answering),
        (temporary(TemporaryReason::Unclassified), answering),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
            answering,
        ),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
            answering,
        ),
    ];
    for (answer, expected) in rows {
        let attempt = of_another_boot(1);
        let profile = Profile::new();
        profile.record(&[&attempt]);
        let list_before = profile.read(ATTEMPT_LIST);
        let store = Store::answering(&[answer]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        assert_eq!(report, Ok(expected), "{answer:?}");
        assert_eq!(store.asked(), [attempt.bytes()], "{answer:?}");
        assert_eq!(store.available_asked(), 0, "{answer:?}");
        let list_after = profile.read(ATTEMPT_LIST);
        if expected.retired + expected.dropped == 1 {
            assert_eq!(list_after, None, "{answer:?}: the last entry went");
        } else {
            assert_eq!(list_after, list_before, "{answer:?}: byte for byte");
        }
    }
}

/// RA16 (property "port default answers `Ok`"; invariant H8, the port half).
/// A file system that does not override `FileSystem::remove_attempts_anyway`
/// gets the default body, which drops nothing and answers `Io(Unsupported)`:
/// the call fails with the candidate still listed byte for byte. Beside an
/// entry the store deleted, write A stands and write B drops nothing (H1 steps
/// 6 and 7).
#[test]
fn a_file_system_without_the_writer_drops_nothing() {
    let files = WithoutTheWriter {
        retire_fails: false,
    };

    let candidate = of_another_boot(1);
    let alone = Profile::new();
    alone.record(&[&candidate]);
    let list_before = alone.read(ATTEMPT_LIST);
    let store = Store::answering(&[NO_SERVICE]);
    assert_eq!(
        alone.remove_anyway(&files, &store),
        Err(StoreError::Io(io::ErrorKind::Unsupported))
    );
    assert_eq!(store.asked(), [candidate.bytes()]);
    assert_eq!(alone.read(ATTEMPT_LIST), list_before);

    let deleted = of_another_boot(2);
    let beside = Profile::new();
    beside.record(&[&deleted, &candidate]);
    let store = Store::answering(&[DELETED, PENDING]);
    assert_eq!(
        beside.remove_anyway(&files, &store),
        Err(StoreError::Io(io::ErrorKind::Unsupported))
    );
    assert_eq!(store.asked(), [deleted.bytes(), candidate.bytes()]);
    assert_eq!(beside.entries(), [entry(ATTEMPT, &candidate)]);
}

/// RA17 (property "locator rule skipped"; H1 step 4, the crash window of H9).
/// The locator file of kind `0x10` holds the name, and no key file of kind
/// `0x10` makes it live: none at all (a crash right after the key file of a
/// removal or a clearing went), or one of tier T2 (a crash of a change away from
/// T1 before its listing). The named entry is never asked and never dropped; the
/// candidate goes, and the locator file stays. A locator file that does not
/// decode refuses the whole call with nothing asked and the list byte for byte.
#[test]
fn a_name_held_by_a_locator_file_without_a_key_file_is_never_dropped() {
    let held = of_another_boot(1);
    let candidate = of_another_boot(2);
    for key_file in [None, Some(t2_key_file_bytes())] {
        let profile = Profile::t1_with_a_live_entry(&held);
        profile.record(&[&candidate]);
        match &key_file {
            None => profile.remove_file(KEY_FILE),
            Some(bytes) => profile.write(KEY_FILE, bytes),
        }
        let case = if key_file.is_none() {
            "no key file"
        } else {
            "a key file of kind 0x20"
        };
        let store = Store::answering(&[NO_SERVICE, NO_SERVICE]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        assert_eq!(
            report,
            Ok(RemoveAnywayReport {
                dropped: 1,
                kept_named_by_the_locator: 1,
                ..NOTHING
            }),
            "{case}"
        );
        assert_eq!(store.asked(), [candidate.bytes()], "{case}");
        assert_eq!(store.available_asked(), 0, "{case}");
        assert_eq!(profile.entries(), [entry(ATTEMPT, &held)], "{case}");
        assert_eq!(
            profile.t1_locator_payload(),
            Some(held.bytes().to_vec()),
            "{case}"
        );
    }

    let mut oversized = [[1, 0x10].as_slice(), held.bytes()].concat();
    oversized.resize(LOCATOR_MAX_LEN + 1, b'0');
    let unusable = [
        [[2, 0x10].as_slice(), held.bytes()].concat(),
        vec![1, 0x10],
        oversized,
    ];
    for locator in unusable {
        let profile = Profile::t1_with_a_live_entry(&held);
        profile.record(&[&candidate]);
        profile.remove_file(KEY_FILE);
        profile.write(T1_LOCATOR, &locator);
        let list_before = profile.read(ATTEMPT_LIST);
        let store = Store::answering(&[NO_SERVICE, NO_SERVICE]);

        let report = profile.remove_anyway(&PlatformFiles, &store);

        let shape = locator.get(..2);
        assert_eq!(
            report,
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{shape:?}, {} bytes",
            locator.len()
        );
        assert!(store.asked().is_empty(), "{shape:?}");
        assert_eq!(profile.read(ATTEMPT_LIST), list_before, "{shape:?}");
    }
}
