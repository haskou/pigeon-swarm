// SPDX-License-Identifier: AGPL-3.0-only
//! A verdict of the rules is applied by `apply_in` only: against the bytes it was decided from,
//! to its subjects and no other schedule (ADR 0028 section 2.6). A verdict is decided in one
//! transaction and applied in another here, which a caller never does: it is how these tests make
//! another writer move the record in between.

use pigeon_core::rotation::rounds::{self, DueRound, RoundVerdict};

use super::profile::{MAXIMUM, Profile};
use super::{key, network};
use crate::error::{OwnDeviceError, StoreError};
use crate::rotation_mark::{apply_in, load, read_in};

const CHANGED: StoreError = StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged);

/// The completion of `round`, decided from the stored record and not applied.
fn decided_completion(profile: &Profile, round: DueRound) -> RoundVerdict {
    profile
        .database
        .transaction(|transaction| {
            rounds::complete(&read_in(transaction)?, round).map_err(StoreError::from)
        })
        .unwrap()
}

/// `verdict`, applied in a transaction of its own.
fn apply(profile: &Profile, verdict: RoundVerdict) -> Result<(), StoreError> {
    profile
        .database
        .transaction(|transaction| apply_in(transaction, verdict))
}

/// Two mailboxes `a` and `b` that hold the same schedule, each with its round sealed, and the
/// handles of both, in the order of the networks.
fn two_equal_mailboxes() -> (Profile, [DueRound; 2]) {
    let profile = Profile::new();
    let mailboxes = [network(b"a"), network(b"b")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let [first, second]: [DueRound; 2] = profile.due(&mailboxes, 9_000).try_into().unwrap();
    (profile, [first, second])
}

#[test]
fn a_completion_decided_for_one_mailbox_writes_it_and_leaves_the_equal_schedule_of_the_other() {
    let (profile, [round_a, _round_b]) = two_equal_mailboxes();
    let (a, b) = (network(b"a"), network(b"b"));
    let before = load(&profile.database).unwrap().unwrap();
    assert_eq!(
        before.mailbox(&a),
        before.mailbox(&b),
        "control: the two schedules are equal, so equal bytes"
    );
    let b_before = profile.schedule(&b);

    let verdict = decided_completion(&profile, round_a);
    assert_eq!(verdict.subjects().collect::<Vec<_>>(), vec![&a]);
    apply(&profile, verdict).unwrap();

    let after = load(&profile.database).unwrap().unwrap();
    let a_after = after.mailbox(&a).unwrap();
    assert!(
        a_after.rounds().is_empty(),
        "the completion of a is written"
    );
    assert_eq!(a_after.rotated_for().count(), 1);
    assert_eq!(
        after.mailbox(&b),
        Some(&b_before),
        "the schedule of b is as it was"
    );
}

#[test]
fn a_verdict_applied_after_another_write_to_the_record_is_refused_and_writes_nothing() {
    let (profile, [round_a, round_b]) = two_equal_mailboxes();
    let verdict = decided_completion(&profile, round_a);
    // Another writer moves the record (the completion of the other mailbox).
    profile.complete(round_b).unwrap();
    let moved = profile.record_bytes();

    assert_eq!(apply(&profile, verdict), Err(CHANGED));

    assert_eq!(
        profile.record_bytes(),
        moved,
        "the record bytes are unchanged"
    );
}

#[test]
fn a_verdict_decided_from_no_record_is_refused_once_a_record_exists() {
    let profile = Profile::new();
    let verdict = profile
        .database
        .transaction(|transaction| {
            rounds::join(
                &read_in(transaction)?,
                (&[key()], &[network(b"a")]),
                (1_000, MAXIMUM),
                |_| Ok::<_, StoreError>(9_000),
            )
        })
        .unwrap()
        .unwrap();
    profile
        .join(&[key()], &[network(b"b")], (1_000, 9_000))
        .0
        .unwrap();
    let moved = profile.record_bytes();

    assert_eq!(apply(&profile, verdict), Err(CHANGED));

    assert_eq!(profile.record_bytes(), moved);
}

#[test]
fn a_handle_whose_seal_was_not_applied_is_refused_by_link_and_by_complete() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let (sealing, mut handles) = profile
        .database
        .transaction(|transaction| {
            rounds::due(&read_in(transaction)?, &mailboxes, (9_000, MAXIMUM))
                .map_err(StoreError::from)
        })
        .unwrap();
    drop(sealing);
    let handle = handles.remove(0);
    let before = profile.record_bytes();
    let unknown = Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown));

    assert_eq!(profile.link(&handle, 2), unknown);
    assert_eq!(profile.complete(handle), unknown);

    assert_eq!(profile.record_bytes(), before, "nothing is written");
}

#[test]
fn a_clamp_of_a_mailbox_that_is_no_longer_held_names_it_as_a_subject_and_is_stored() {
    let profile = Profile::new();
    let (held, gone) = (network(b"held"), network(b"gone"));
    profile
        .join(
            &[key()],
            &[held.clone(), gone.clone()],
            (1_000_000, 1_150_000),
        )
        .0
        .unwrap();
    let verdict = profile
        .database
        .transaction(|transaction| {
            rounds::due(
                &read_in(transaction)?,
                std::slice::from_ref(&held),
                (100, MAXIMUM),
            )
            .map(|(verdict, _)| verdict)
            .map_err(StoreError::from)
        })
        .unwrap()
        .unwrap();
    assert_eq!(verdict.subjects().collect::<Vec<_>>(), vec![&gone, &held]);

    apply(&profile, verdict).unwrap();

    let stored = profile.schedule(&gone);
    let round = &stored.rounds()[0];
    assert_eq!((round.written_at(), round.deadline()), (100, 100 + MAXIMUM));
    assert!(
        !round.is_sealed(),
        "a mailbox that is not held is not sealed"
    );
}

#[test]
fn a_verdict_replaces_the_schedules_of_its_subjects_and_keeps_every_other_stored_schedule() {
    let profile = Profile::new();
    let (a, b, c) = (network(b"a"), network(b"b"), network(b"c"));
    profile
        .join(&[key()], &[a.clone(), b.clone(), c.clone()], (1_000, 9_000))
        .0
        .unwrap();
    let (b_before, c_before) = (profile.schedule(&b), profile.schedule(&c));
    let other = key();

    // A join for `a` alone: the key is new to `a`'s open round and joins it.
    profile
        .join(&[other], std::slice::from_ref(&a), (2_000, 9_500))
        .0
        .unwrap();

    assert_eq!(profile.schedule(&b), b_before);
    assert_eq!(profile.schedule(&c), c_before);
    assert_eq!(profile.schedule(&a).rounds()[0].keys().count(), 2);
}
