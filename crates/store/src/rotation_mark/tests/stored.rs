// SPDX-License-Identifier: AGPL-3.0-only
//! The calls that read and write the record in a transaction, on a real `SQLCipher` file with a
//! real key, a scripted time and a scripted draw: what a failure leaves behind, and what survives
//! a restart.

use pigeon_core::rotation::rounds::DueRound;
use pigeon_proto::identity_records::NetworkId;

use super::profile::{MAXIMUM, Profile, complete_in, link_in};
use super::{key, network, sorted_keys};
use crate::error::{OwnDeviceError, StoreError};
use crate::rotation_mark::{load, unfinished};

#[test]
fn nothing_is_stored_until_a_revocation_joins() {
    let profile = Profile::new();
    assert_eq!(load(&profile.database).unwrap(), None);
    assert_eq!(profile.due(&[network(b"public")], 1_000).len(), 0);
}

#[test]
fn a_joined_revocation_is_stored_with_a_deadline_per_mailbox_and_survives_a_restart() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"private"), network(b"public")]);
    let (outcome, draws) = profile.join(&[revoked], &mailboxes, (1_000, 9_000));
    assert_eq!((outcome, draws), (Ok(true), 2), "one draw per mailbox");
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    for mailbox in &mailboxes {
        let rounds = mark.mailbox(mailbox).unwrap().rounds();
        assert_eq!(rounds.len(), 1);
        assert_eq!(
            (rounds[0].written_at(), rounds[0].deadline()),
            (1_000, 9_000)
        );
        assert!(!rounds[0].is_sealed());
        assert_eq!(rounds[0].keys().collect::<Vec<_>>(), vec![&revoked]);
    }
}

#[test]
fn a_clamped_deadline_survives_a_reload() {
    let mut profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000_000, 1_150_000))
        .0
        .unwrap();
    // The clock reads far earlier: nothing is due, but the clamp is stored.
    assert_eq!(profile.due(&mailboxes, 100).len(), 0);
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let round = &mark.mailbox(&mailboxes[0]).unwrap().rounds()[0];
    assert_eq!((round.written_at(), round.deadline()), (100, 100 + MAXIMUM));
    assert!(!round.is_sealed());
}

#[test]
fn a_join_after_a_clock_set_back_below_a_sealed_round_leaves_a_record_that_loads_and_completes() {
    let mut profile = Profile::new();
    let (first, late, mailboxes) = (key(), key(), [network(b"public")]);
    let deadline = 1_000_000 + MAXIMUM;
    profile
        .join(&[first], &mailboxes, (1_000_000, deadline))
        .0
        .unwrap();
    let mut due = profile.due(&mailboxes, deadline);
    assert_eq!(due.len(), 1, "the rotation of round 1 started and retries");
    // The clock is corrected back to 500; another own device is revoked.
    let (outcome, draws) = profile.join(&[late], &mailboxes, (500, 900));
    assert_eq!((outcome, draws), (Ok(true), 1));
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let rounds = mark.mailbox(&mailboxes[0]).unwrap().rounds();
    assert_eq!(
        (
            rounds[0].written_at(),
            rounds[0].deadline(),
            rounds[0].is_sealed()
        ),
        (500, 500 + MAXIMUM, true)
    );
    assert_eq!((rounds[1].written_at(), rounds[1].deadline()), (500, 900));
    // Round 1 still completes, and round 2 stays.
    profile.complete(due.remove(0)).unwrap();
    let mark = load(&profile.database).unwrap().unwrap();
    let mailbox = mark.mailbox(&mailboxes[0]).unwrap();
    assert!(mailbox.is_rotated_for(&first) && !mailbox.is_rotated_for(&late));
    assert_eq!(mailbox.rounds().len(), 1);
}

#[test]
fn the_networks_and_the_rotated_for_keys_of_a_stored_mark_are_listed_in_byte_order() {
    let profile = Profile::new();
    let keys = sorted_keys(2);
    let mailboxes = [network(b"public"), network(b"private")];
    profile.join(&keys, &mailboxes, (1_000, 9_000)).0.unwrap();
    for round in profile.due(&mailboxes, 9_000) {
        profile.complete(round).unwrap();
    }
    let mark = load(&profile.database).unwrap().unwrap();
    assert_eq!(
        mark.networks().cloned().collect::<Vec<_>>(),
        vec![network(b"private"), network(b"public")]
    );
    for network in &mailboxes {
        let schedule = mark.mailbox(network).unwrap();
        assert_eq!(schedule.rotated_for().copied().collect::<Vec<_>>(), keys);
    }
}

#[test]
fn a_due_round_is_sealed_and_stored_and_comes_back_until_it_completes() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    assert_eq!(profile.due(&mailboxes, 8_999).len(), 0);
    let due = profile.due(&mailboxes, 9_000);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].network(), &mailboxes[0]);
    assert_eq!(due[0].keys().collect::<Vec<_>>(), vec![&revoked]);
    profile.restart();
    let again = profile.due(&mailboxes, 9_001);
    assert_eq!(again, due, "the rotation goes on until the round completes");
    let mark = load(&profile.database).unwrap().unwrap();
    assert!(mark.mailbox(&mailboxes[0]).unwrap().rounds()[0].is_sealed());
}

#[test]
fn completing_a_round_moves_its_keys_and_removes_it_for_good() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let first = profile.due(&mailboxes, 9_000).remove(0);
    let twin = profile.due(&mailboxes, 9_000).remove(0);
    profile.complete(first).unwrap();
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let mailbox = mark.mailbox(&mailboxes[0]).unwrap();
    assert!(mailbox.is_rotated_for(&revoked));
    assert_eq!(mailbox.rounds().len(), 0);
    assert_eq!(profile.due(&mailboxes, 99_000).len(), 0);
    assert_eq!(
        profile.complete(twin),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    );
}

#[test]
fn the_completion_is_stored_with_the_transaction_that_carries_it_or_not_at_all() {
    let profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let mut due = profile.due(&mailboxes, 9_000);
    let twin = profile.due(&mailboxes, 9_000).remove(0);
    let refused = StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged);
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        complete_in(transaction, due.remove(0))?;
        Err(refused)
    });
    assert_eq!(outcome, Err(refused));
    let mark = load(&profile.database).unwrap().unwrap();
    assert!(
        !mark
            .mailbox(&mailboxes[0])
            .unwrap()
            .is_rotated_for(&revoked)
    );
    profile.complete(twin).unwrap();
}

#[test]
fn a_stored_record_that_is_not_canonical_is_refused_and_not_written_over() {
    let profile = Profile::new();
    profile
        .database
        .put("own.rotation_mark.v1", &[1, 0])
        .unwrap();
    let malformed = StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed);
    assert_eq!(load(&profile.database), Err(malformed));
    let (outcome, _) = profile.join(&[key()], &[network(b"public")], (1_000, 9_000));
    assert_eq!(outcome, Err(malformed));
    assert_eq!(
        profile
            .database
            .get("own.rotation_mark.v1")
            .unwrap()
            .unwrap()
            .as_slice(),
        &[1, 0]
    );
}

/// A profile with a joined revocation and its round due and sealed.
fn profile_with_a_due_round() -> (Profile, [NetworkId; 1], DueRound) {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000).remove(0);
    (profile, mailboxes, due)
}

#[test]
fn a_link_is_stored_with_the_round_and_comes_back_after_a_restart() {
    let (mut profile, mailboxes, due) = profile_with_a_due_round();
    assert_eq!(profile.links(&mailboxes, 9_001), vec![None], "none before");

    profile.link(&due, 2).unwrap();

    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2), "in the record");
    profile.restart();
    assert_eq!(
        profile.links(&mailboxes, 9_002),
        vec![Some(2)],
        "the round the store hands out again names the version"
    );
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2));
}

#[test]
fn a_link_and_a_failing_step_in_one_transaction_store_neither() {
    let (profile, mailboxes, due) = profile_with_a_due_round();
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        link_in(transaction, &due, 2)?;
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    });
    assert_eq!(
        outcome,
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    );
    assert_eq!(profile.stored_link(&mailboxes[0]), None, "rolled back");
    // Control: the same link in a transaction that commits is stored.
    profile.link(&due, 2).unwrap();
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2));
}

#[test]
fn no_stored_mark_means_no_rotation_that_is_not_finished() {
    let profile = Profile::new();

    assert_eq!(
        unfinished(&profile.database, &[network(b"public")]),
        Ok(Vec::new())
    );
}

#[test]
fn a_pending_round_is_not_finished_in_its_network_and_only_there() {
    let profile = Profile::new();
    let (public, private) = (network(b"public"), network(b"private"));
    profile
        .join(&[key()], std::slice::from_ref(&public), (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, &[private.clone(), public.clone()]),
        Ok(vec![public])
    );
}

#[test]
fn the_networks_are_listed_in_ascending_byte_order() {
    let profile = Profile::new();
    let mailboxes = [network(b"c"), network(b"a"), network(b"b")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(vec![network(b"a"), network(b"b"), network(b"c")])
    );
}

#[test]
fn a_sealed_round_is_not_finished_until_it_completes() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let mut due = profile.due(&mailboxes, 9_000);
    assert_eq!(due.len(), 1, "the round is sealed now");

    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(mailboxes.to_vec())
    );
    profile.complete(due.remove(0)).unwrap();
    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(Vec::new()),
        "a completed round leaves its keys as rotated for and no round"
    );
}

#[test]
fn a_network_that_holds_no_own_mailbox_any_more_is_not_listed() {
    let profile = Profile::new();
    let (kept, removed) = (network(b"kept"), network(b"removed"));
    profile
        .join(&[key()], &[kept.clone(), removed], (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, std::slice::from_ref(&kept)),
        Ok(vec![kept])
    );
    assert_eq!(unfinished(&profile.database, &[]), Ok(Vec::new()));
}

#[test]
fn the_read_writes_nothing_where_the_due_call_would_clamp_and_seal() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000_000, 1_009_000))
        .0
        .unwrap();
    let stored = profile.record_bytes();

    let listed = unfinished(&profile.database, &mailboxes);

    assert_eq!(listed, Ok(mailboxes.to_vec()));
    assert_eq!(profile.record_bytes(), stored, "no seal, no clamp");
    // Control: the due call at a time before the round was written does write.
    profile.due(&mailboxes, 5_000);
    assert_ne!(profile.record_bytes(), stored);
}

#[test]
fn a_stored_mark_that_does_not_decode_is_refused_and_left_as_it_is() {
    let profile = Profile::new();
    profile
        .database
        .put("own.rotation_mark.v1", b"not a mark")
        .unwrap();
    let stored = profile.record_bytes();

    assert_eq!(
        unfinished(&profile.database, &[network(b"public")]),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
    assert_eq!(profile.record_bytes(), stored);
}

#[test]
fn every_refusal_of_the_rules_is_the_error_the_record_names() {
    use pigeon_core::rotation::rounds::{RoundRefusal, ScheduleMalformed};
    for (refusal, error) in [
        (RoundRefusal::Full, OwnDeviceError::RotationMarkFull),
        (
            RoundRefusal::DeadlineInvalid,
            OwnDeviceError::RotationDeadlineInvalid,
        ),
        (RoundRefusal::Unknown, OwnDeviceError::RotationRoundUnknown),
        (
            RoundRefusal::LinkRefused,
            OwnDeviceError::RotationLinkRefused,
        ),
        (
            RoundRefusal::Malformed(ScheduleMalformed::Empty),
            OwnDeviceError::RotationMarkMalformed,
        ),
    ] {
        assert_eq!(StoreError::from(refusal), StoreError::OwnDevice(error));
    }
}
