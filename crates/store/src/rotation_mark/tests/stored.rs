// SPDX-License-Identifier: AGPL-3.0-only
//! The calls that read and write the record in a transaction, on a real `SQLCipher` file with a
//! real key, a scripted time and a scripted draw: what a failure leaves behind, and what survives
//! a restart.

use pigeon_core::rotation::rounds::DueRound;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_proto::identity_records::NetworkId;

use super::profile::{Profile, complete_in, link_in};
use super::{network, sorted_keys};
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
    let (revoked, mailboxes) = (
        device_auth_public_key(),
        [network(b"private"), network(b"public")],
    );
    let (outcome, draws) = profile.join(&[revoked], &mailboxes, 1_000, 9_000);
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
fn the_completion_is_stored_with_the_transaction_that_carries_it_or_not_at_all() {
    let profile = Profile::new();
    let (revoked, mailboxes) = (device_auth_public_key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, 1_000, 9_000)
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

/// A profile with a joined revocation and its round due and sealed.
fn profile_with_a_due_round() -> (Profile, [NetworkId; 1], DueRound) {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[device_auth_public_key()], &mailboxes, 1_000, 9_000)
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000).remove(0);
    (profile, mailboxes, due)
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

/// A stored record that is not canonical, or not a mark at all, is refused by
/// the load, the join and the read of what is unfinished, and left as it is.
#[test]
fn a_stored_record_that_does_not_decode_is_refused_and_left_as_it_is() {
    let malformed = StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed);
    for stored in [&[1_u8, 0][..], b"not a mark"] {
        let profile = Profile::new();
        profile
            .database
            .put("own.rotation_mark.v1", stored)
            .unwrap();

        assert_eq!(load(&profile.database), Err(malformed), "load {stored:?}");
        let (joined, _) = profile.join(
            &[device_auth_public_key()],
            &[network(b"public")],
            1_000,
            9_000,
        );
        assert_eq!(joined, Err(malformed), "join {stored:?}");
        assert_eq!(
            unfinished(&profile.database, &[network(b"public")]),
            Err(malformed),
            "unfinished {stored:?}"
        );
        assert_eq!(
            profile.record_bytes(),
            Some(stored.to_vec()),
            "{stored:?} is left as it is"
        );
    }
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
        .join(
            &[device_auth_public_key()],
            std::slice::from_ref(&public),
            1_000,
            9_000,
        )
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, &[private.clone(), public.clone()]),
        Ok(vec![public])
    );
}

/// The networks of a stored mark, the networks a read lists as unfinished and
/// the keys a mailbox was rotated for come out in ascending byte order.
#[test]
fn the_networks_and_the_rotated_for_keys_are_listed_in_byte_order() {
    let profile = Profile::new();
    let keys = sorted_keys(2);
    let mailboxes = [network(b"c"), network(b"a"), network(b"b")];
    let ascending = vec![network(b"a"), network(b"b"), network(b"c")];
    profile.join(&keys, &mailboxes, 1_000, 9_000).0.unwrap();

    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(ascending.clone())
    );
    for round in profile.due(&mailboxes, 9_000) {
        profile.complete(round).unwrap();
    }
    let mark = load(&profile.database).unwrap().unwrap();
    assert_eq!(mark.networks().cloned().collect::<Vec<_>>(), ascending);
    for network in &mailboxes {
        let schedule = mark.mailbox(network).unwrap();
        assert_eq!(schedule.rotated_for().copied().collect::<Vec<_>>(), keys);
    }
}

#[test]
fn a_sealed_round_is_not_finished_until_it_completes() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[device_auth_public_key()], &mailboxes, 1_000, 9_000)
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
        .join(
            &[device_auth_public_key()],
            &[kept.clone(), removed],
            1_000,
            9_000,
        )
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
        .join(
            &[device_auth_public_key()],
            &mailboxes,
            1_000_000,
            1_009_000,
        )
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
