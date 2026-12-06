// SPDX-License-Identifier: AGPL-3.0-only
//! `DeviceListJoin::accept` on a list refused as `CONFLICT` (ADR 0014 section 2.4.1, "Revocations
//! carried by a list refused as `CONFLICT`"), with real dual-signed lists and real device keys. The
//! tests are the (crypto) ones of section 2.13 "Lists refused as `CONFLICT`"; the node's part (the
//! answer, the purge, the transaction) is not tested here.
//!
//! The scenario is the one of the ADR: the node holds v4, which revokes K
//! (device 2) and lists J (device 1); v6 never saw v4, so it lists K and
//! revokes J.

use super::stale_tests::third;
use super::tests::{Acceptor, Fixture};
use super::*;
use crate::device_auth::DeviceAuthKey;
use crate::dual_signature::verification_count::{self, ONE_DUAL_VERIFY};
use crate::identity_records::device_list::DeviceStatus;
use crate::mothers::{SignatureHalf, flipped_device_list};
use crate::test_directory::{device, public, set_of};

/// v6's devices: J revoked, K listed.
fn revokes_j_lists_k(fixture: &Fixture) -> DeviceSet {
    let mut devices = fixture.both();
    devices.revoke(&public(&fixture.first)).expect("revoked");
    devices
}

/// J and K both revoked: the merge of v4 and v6.
fn both_revoked(fixture: &Fixture) -> DeviceSet {
    let mut devices = fixture.second_revoked();
    devices.revoke(&public(&fixture.first)).expect("revoked");
    devices
}

fn learned_join(outcome: Result<AcceptOutcome, RecordError>) -> DeviceListJoin {
    match outcome {
        Ok(AcceptOutcome::ConflictLearned(join)) => join,
        other => panic!("expected a refusal that teaches, got {other:?}"),
    }
}

// Revives one, revokes another.

#[test]
fn a_list_refused_as_a_revival_still_revokes_the_other_key_it_revokes() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let outcome = fixture.outcome(6, &revokes_j_lists_k(&fixture), Some(&v4));
    let after = learned_join(outcome);
    assert_eq!(
        after.devices().status(&public(&fixture.first)),
        Some(DeviceStatus::Revoked(device(1))),
        "J is revoked"
    );
    assert_eq!(
        after.devices().status(&public(&fixture.second)),
        Some(DeviceStatus::Revoked(device(2))),
        "K, which v6 lists, stays revoked"
    );
    assert_eq!(after.version(), 4, "the floor stays at 4");
    assert_eq!(after.active_device(device(1)), None, "J no longer writes");
    assert_eq!(
        after.no_longer_active(&v4),
        vec![(device(1), public(&fixture.first))],
        "J is named for the purge"
    );
}

#[test]
fn after_a_refusal_that_taught_a_tombstone_the_merge_is_accepted() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let after = learned_join(fixture.outcome(6, &revokes_j_lists_k(&fixture), Some(&v4)));
    let merge = fixture.outcome(7, &both_revoked(&fixture), Some(&after));
    match merge {
        Ok(AcceptOutcome::Accepted(join)) => {
            assert_eq!(join.version(), 7);
            assert_eq!(join.devices().revoked().len(), 2);
        }
        other => panic!("the merge v7 is accepted, got {other:?}"),
    }
}

#[test]
fn a_refusal_that_teaches_nothing_new_is_a_plain_conflict() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    // v6 lists K and J, revokes nothing.
    assert_eq!(
        fixture.outcome(6, &fixture.both(), Some(&v4)),
        Ok(AcceptOutcome::Conflict)
    );
}

#[test]
fn a_replay_of_a_refused_list_after_learning_is_a_plain_conflict_and_changes_nothing() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let v6 = revokes_j_lists_k(&fixture);
    let after = learned_join(fixture.outcome(6, &v6, Some(&v4)));
    assert_eq!(
        fixture.outcome(6, &v6, Some(&after)),
        Ok(AcceptOutcome::Conflict)
    );
}

#[test]
fn a_list_that_revokes_without_reviving_is_accepted_with_its_version() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let accepted = fixture.outcome(6, &both_revoked(&fixture), Some(&v4));
    match accepted {
        Ok(AcceptOutcome::Accepted(join)) => assert_eq!(join.version(), 6),
        other => panic!("expected an accepted list, got {other:?}"),
    }
}

// Both orders.

#[test]
fn v4_then_v6_and_v6_then_v4_end_with_the_same_revoked_keys() {
    let fixture = Fixture::new();
    let v4_bytes = fixture.alice.device_list(4, &fixture.second_revoked());
    let v6_bytes = fixture.alice.device_list(6, &revokes_j_lists_k(&fixture));
    let keys = fixture.alice.keys();

    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let v4_then_v6 = learned_join(DeviceListJoin::accept(&v6_bytes, &keys, Some(&v4)));

    let v6 = fixture
        .accept(6, &revokes_j_lists_k(&fixture), None)
        .expect("v6");
    let v6_then_v4 = match DeviceListJoin::learn_from_stale(&v4_bytes, &keys, &v6) {
        Ok(StaleOutcome::Learned(join)) => join,
        other => panic!("v4 below v6 teaches K, got {other:?}"),
    };

    let mut expected = vec![public(&fixture.first), public(&fixture.second)];
    expected.sort_by_key(DeviceAuthPublicKey::serialize);
    for join in [&v4_then_v6, &v6_then_v4] {
        assert_eq!(join.devices().revoked(), expected);
        assert_eq!(join.active_device(device(1)), None);
        assert_eq!(join.active_device(device(2)), None);
    }
}

// A bad signature teaches nothing.

#[test]
fn a_refused_list_with_a_bad_signature_is_invalid_and_teaches_nothing() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let v6 = fixture.alice.device_list(6, &revokes_j_lists_k(&fixture));
    let keys = fixture.alice.keys();
    // Control: the genuine list teaches.
    learned_join(DeviceListJoin::accept(&v6, &keys, Some(&v4)));
    for corrupted in [
        flipped_device_list(&v6, SignatureHalf::Classical),
        flipped_device_list(&v6, SignatureHalf::PostQuantum),
    ] {
        assert_eq!(
            DeviceListJoin::accept(&corrupted, &keys, Some(&v4)),
            Err(RecordError::InvalidSignature)
        );
    }
}

// Nothing but tombstones.

#[test]
fn a_refused_list_adds_no_key_changes_no_id_and_removes_no_entry() {
    let fixture = Fixture::new();
    let (added, kept) = (third(), third());
    // v4: J (device 1) and Z (device 3) listed, K (device 2) revoked.
    let mut held = set_of(&[(1, &fixture.first), (2, &fixture.second), (3, &kept)]);
    held.revoke(&public(&fixture.second)).expect("revoked");
    let v4 = fixture.accept(4, &held, None).expect("v4");
    // v6 lists K under another id, revokes J under another id, adds a device
    // and leaves Z out.
    let mut sent = set_of(&[(7, &fixture.second), (6, &fixture.first), (4, &added)]);
    sent.revoke(&public(&fixture.first)).expect("revoked");
    let after = learned_join(fixture.outcome(6, &sent, Some(&v4)));
    assert_eq!(after.devices().status(&public(&added)), None, "no addition");
    assert_eq!(
        after.devices().status(&public(&kept)),
        Some(DeviceStatus::Active(device(3))),
        "a key the list leaves out stays"
    );
    assert_eq!(
        after.devices().status(&public(&fixture.second)),
        Some(DeviceStatus::Revoked(device(2))),
        "the revived key keeps its id and stays revoked"
    );
    assert_eq!(
        after.devices().status(&public(&fixture.first)),
        Some(DeviceStatus::Revoked(device(1))),
        "the tombstoned key keeps the join's id"
    );
    assert_eq!(after.devices().entries().len(), 3);
    assert_eq!(after.version(), 4);
}

#[test]
fn an_unknown_key_tombstone_is_added_as_revoked_and_leaves_an_active_holder_alone() {
    let fixture = Fixture::new();
    let unknown = third();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    // v6 lists K (the revival) and revokes a key the join never held, under
    // device 1, which J holds.
    let mut sent = set_of(&[(2, &fixture.second), (1, &unknown)]);
    sent.revoke(&public(&unknown)).expect("revoked");
    let after = learned_join(fixture.outcome(6, &sent, Some(&v4)));
    assert_eq!(
        after.devices().status(&public(&unknown)),
        Some(DeviceStatus::Revoked(device(1)))
    );
    assert_eq!(
        after.active_device(device(1)).expect("still active").key(),
        &public(&fixture.first)
    );
    assert_eq!(after.no_longer_active(&v4), Vec::new());
}

// The 1 024-entry cap.

/// A join at the cap: revoked filler keys (the first one returned), then J
/// and K listed.
fn join_at_the_cap(fixture: &Fixture) -> (DeviceListJoin, DeviceAuthKey) {
    let mut set = DeviceSet::new();
    let mut first_revoked = None;
    for _ in 0..MAX_DEVICE_ENTRIES - 2 {
        let key = third();
        set.add(device(3), public(&key)).expect("added");
        set.revoke(&public(&key)).expect("revoked");
        first_revoked.get_or_insert(key);
    }
    set.add(device(1), public(&fixture.first)).expect("added");
    set.add(device(2), public(&fixture.second)).expect("added");
    assert_eq!(set.entries().len(), MAX_DEVICE_ENTRIES);
    let join = fixture.accept(4, &set, None).expect("the join at the cap");
    (join, first_revoked.expect("fillers"))
}

#[test]
fn at_the_cap_a_refusal_whose_only_tombstone_is_an_unknown_key_changes_nothing() {
    let fixture = Fixture::new();
    let (join, revoked) = join_at_the_cap(&fixture);
    let unknown = third();
    // Revives a revoked filler, revokes a key the full join cannot hold.
    let mut sent = set_of(&[(3, &revoked), (4, &unknown)]);
    sent.revoke(&public(&unknown)).expect("revoked");
    assert_eq!(
        fixture.outcome(6, &sent, Some(&join)),
        Ok(AcceptOutcome::Conflict)
    );
}

#[test]
fn at_the_cap_a_refusal_that_revokes_a_known_key_is_learned() {
    let fixture = Fixture::new();
    let (join, revoked) = join_at_the_cap(&fixture);
    // Revives a revoked filler and revokes J, which the join holds.
    let mut sent = set_of(&[(3, &revoked), (1, &fixture.first)]);
    sent.revoke(&public(&fixture.first)).expect("revoked");
    let after = learned_join(fixture.outcome(6, &sent, Some(&join)));
    assert_eq!(after.devices().entries().len(), MAX_DEVICE_ENTRIES);
    assert_eq!(
        after.devices().status(&public(&fixture.first)),
        Some(DeviceStatus::Revoked(device(1)))
    );
    assert_eq!(after.version(), 4);
}

// Equal-version fork.

#[test]
fn an_equal_version_fork_that_lists_k_and_revokes_j_goes_to_the_stale_path() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    let fork = fixture.alice.device_list(4, &revokes_j_lists_k(&fixture));
    assert!(
        matches!(
            DeviceListJoin::accept(&fork, &fixture.alice.keys(), Some(&v4)),
            Err(RecordError::NotNewer {
                received: 4,
                known: 4
            })
        ),
        "accept does not take a list at the floor, and it is not a revival"
    );
    match DeviceListJoin::learn_from_stale(&fork, &fixture.alice.keys(), &v4) {
        Ok(StaleOutcome::Learned(after)) => {
            assert_eq!(after.active_device(device(1)), None);
            assert_eq!(after.version(), 4);
        }
        other => panic!("the fork teaches J's tombstone, got {other:?}"),
    }
}

// Planted-bug control.

/// The scenario of the module documentation with the node's step as a
/// parameter, so the control can swap it. Returns the first expectation that
/// does not hold.
fn v4_then_v6(accept: Acceptor) -> Result<(), &'static str> {
    let fixture = Fixture::new();
    let keys = fixture.alice.keys();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .map_err(|_| "v4 is accepted")?;
    // Control: until the node is told, J is an active writer.
    if v4.active_device(device(1)).is_none() {
        return Err("J writes after v4");
    }
    let v6 = fixture.alice.device_list(6, &revokes_j_lists_k(&fixture));
    let Ok(AcceptOutcome::ConflictLearned(after)) = accept(&v6, &keys, Some(&v4)) else {
        return Err("v6 teaches the node J's tombstone");
    };
    if after.version() != 4 {
        return Err("the floor stays at 4");
    }
    if after.active_device(device(1)).is_some() || after.active_device(device(2)).is_some() {
        return Err("J and K do not write");
    }
    let merge = fixture.alice.device_list(7, &both_revoked(&fixture));
    if !matches!(
        accept(&merge, &keys, Some(&after)),
        Ok(AcceptOutcome::Accepted(_))
    ) {
        return Err("the merge v7 is accepted");
    }
    Ok(())
}

#[test]
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "planted shim: only `ConflictLearned` is changed and every other outcome passes through"
)]
fn planted_bug_a_node_that_refuses_the_revival_without_the_tombstones_fails_the_scenario() {
    // A node that answers CONFLICT and drops the list's revocation of J with it.
    let forgetful_conflict: Acceptor = |bytes, keys, current| {
        DeviceListJoin::accept(bytes, keys, current).map(|outcome| match outcome {
            AcceptOutcome::ConflictLearned(_) => AcceptOutcome::Conflict,
            other => other,
        })
    };
    assert_eq!(
        v4_then_v6(forgetful_conflict),
        Err("v6 teaches the node J's tombstone")
    );
    assert_eq!(v4_then_v6(DeviceListJoin::accept), Ok(()));
}

// Signature work counted (ADR 0014 section 2.4: the tombstones of a `CONFLICT`
// list come from the one verification the list already had).

#[test]
fn a_conflict_that_teaches_is_verified_exactly_once() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    verification_count::take();
    let outcome = fixture.outcome(6, &revokes_j_lists_k(&fixture), Some(&v4));
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    let _ = learned_join(outcome);
}

#[test]
fn a_conflict_that_teaches_nothing_is_verified_exactly_once() {
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    verification_count::take();
    assert_eq!(
        fixture.outcome(6, &fixture.both(), Some(&v4)),
        Ok(AcceptOutcome::Conflict)
    );
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
}
