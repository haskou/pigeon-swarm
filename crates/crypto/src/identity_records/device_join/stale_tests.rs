// SPDX-License-Identifier: AGPL-3.0-only
//! `DeviceListJoin::learn_from_stale` (ADR 0014 section 2.4, "Revocations that
//! arrive below the floor", amendment PS-318), with real dual-signed lists
//! and real device keys. The tests are the join's part of the list of section
//! 2.13 "Revival"; the node's part (transactions, purge, `FetchBundle`) is
//! PS-309's. "No signature work" is shown the way a caller sees it: a list
//! with a corrupted signature gets the answer it would get if no signature
//! were looked at.

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceList, DeviceState, IdentityRecordFields, RecordSignature,
    Signed,
};

use super::tests::{Fixture, accepted};
use super::*;
use crate::device_auth::DeviceAuthKey;
use crate::dual_signature::dual_sign;
use crate::dual_signature::verification_count::{self, NONE, ONE_DUAL_VERIFY};
use crate::identity_records::device_list::DeviceStatus;
use crate::seed::Seed;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, public, set_of};

/// The step under test, so the planted-bug control can swap it.
type Learner = fn(&[u8], &AccountKeys, &DeviceListJoin) -> Result<StaleOutcome, RecordError>;

fn learn(
    fixture: &Fixture,
    bytes: &[u8],
    current: &DeviceListJoin,
) -> Result<StaleOutcome, RecordError> {
    DeviceListJoin::learn_from_stale(bytes, &fixture.alice.keys(), current)
}

/// The join after a learned list; panics if the list taught nothing.
fn learned(outcome: Result<StaleOutcome, RecordError>) -> DeviceListJoin {
    match outcome {
        Ok(StaleOutcome::Learned(join)) => join,
        other => panic!("expected a learned join, got {other:?}"),
    }
}

fn decode(bytes: &[u8]) -> Signed<DeviceList> {
    <DeviceList as RecordCodec>::decode(bytes).expect("decodes")
}

fn encode(signed: &Signed<DeviceList>) -> Vec<u8> {
    <DeviceList as RecordCodec>::encode(signed).expect("encodes")
}

/// The same list with one bit of its `XEdDSA` signature flipped.
pub(super) fn corrupt_classical(bytes: &[u8]) -> Vec<u8> {
    let signed = decode(bytes);
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    let post_quantum = Box::new(*signed.signature.post_quantum());
    encode(&Signed {
        fields: signed.fields,
        signature: RecordSignature::new(classical, post_quantum),
    })
}

/// The same list with one bit of its ML-DSA-87 signature flipped.
pub(super) fn corrupt_post_quantum(bytes: &[u8]) -> Vec<u8> {
    let signed = decode(bytes);
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    post_quantum[0] ^= 1;
    encode(&Signed {
        fields: signed.fields,
        signature: RecordSignature::new(*signed.signature.classical(), post_quantum),
    })
}

/// The list's own fields signed by the real account under another signing
/// domain, as a list in a later or foreign format would be.
fn signed_under_another_domain(bytes: &[u8]) -> Vec<u8> {
    let signed = decode(bytes);
    let seed = Seed::from_provisioning(SEED_V1).expect("canonical test seed");
    let (identity, identity_pq) = (
        seed.identity().expect("identity"),
        seed.identity_pq().expect("pq identity"),
    );
    // The next version of the real domain, built at run time: the registered
    // `.v2` string is designed but not yet in the code (ADR 0001 [A4]).
    let mut other_domain = DeviceList::DOMAIN.to_vec();
    *other_domain.last_mut().expect("domain has a version") = b'2';
    let message = signed.fields.signed_message().expect("message");
    let layout = message
        .strip_prefix(DeviceList::DOMAIN)
        .expect("domain prefix");
    let signature = dual_sign(&identity, &identity_pq, &other_domain, layout).expect("signed");
    encode(&Signed {
        fields: signed.fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    })
}

/// The same list with bit 255 set in a listed device key, so the key still
/// decodes structurally but is not the canonical form of any point. A listed
/// entry is never a tombstone, so the malformed key is the only thing a
/// tombstone-first order would not look at. The signature bytes are left as
/// they were, so they no longer verify either.
fn with_non_canonical_listed_key(bytes: &[u8]) -> Vec<u8> {
    let mut signed = decode(bytes);
    let entry = signed
        .fields
        .devices
        .iter_mut()
        .find(|entry| entry.state == DeviceState::Listed)
        .expect("the list has a listed device");
    entry.auth_public_key[DEVICE_AUTH_PUBLIC_KEY_BYTES - 1] |= 0x80;
    encode(&signed)
}

pub(super) fn third() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("random")
}

// ADR 0014 section 2.13, "Revival" -- the two orders of arrival.

/// v6 lists K (device 2) and never saw v4, which revokes K; v6 arrives first.
/// Returns the first expectation that does not hold, so the planted-bug
/// control can show that the scenario sees a node that forgets v4.
fn v6_first(learn_stale: Learner) -> Result<(), &'static str> {
    let fixture = Fixture::new();
    let keys = fixture.alice.keys();
    let v6 = fixture
        .accept(6, &fixture.both(), None)
        .map_err(|_| "v6 is accepted")?;
    // Control: until the node is told, K is an active writer.
    if v6.active_device(device(2)).is_none() {
        return Err("K writes between v6 and v4");
    }
    let v4 = fixture.alice.device_list(4, &fixture.second_revoked());
    let StaleOutcome::Learned(after) =
        learn_stale(&v4, &keys, &v6).map_err(|_| "v4 is not an error")?
    else {
        return Err("v4 teaches the node K's tombstone");
    };
    if after.version() != 6 {
        return Err("the floor stays at 6");
    }
    if after.devices().revoked() != vec![public(&fixture.second)] {
        return Err("the join holds K revoked");
    }
    if after.active_device(device(2)).is_some() {
        return Err("K is no longer the active holder of its id");
    }
    if after.no_longer_active(&v6) != vec![(device(2), public(&fixture.second))] {
        return Err("K is named for the purge");
    }
    if !fixture.is_conflict(8, &fixture.both(), Some(&after)) {
        return Err("a v8 that lists K is CONFLICT");
    }
    if fixture
        .accept(7, &fixture.second_revoked(), Some(&after))
        .is_err()
    {
        return Err("the merge v7 is accepted");
    }
    Ok(())
}

#[test]
fn a_revocation_that_arrives_after_a_higher_list_is_learned_without_moving_the_floor() {
    assert_eq!(v6_first(DeviceListJoin::learn_from_stale), Ok(()));
}

#[test]
fn planted_bug_a_node_that_answers_stale_before_the_tombstone_test_fails_the_v6_first_scenario() {
    // The behaviour before PS-318: a list at or below the floor teaches nothing.
    let before_ps_318: Learner = |_, _, _| Ok(StaleOutcome::NothingNew);
    assert_eq!(
        v6_first(before_ps_318),
        Err("v4 teaches the node K's tombstone")
    );
}

#[test]
fn when_the_revocation_comes_first_the_later_list_that_lists_the_key_is_a_conflict() {
    // The "v4 first" order is accept's (PS-310); the stale step is not asked.
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    assert!(fixture.is_conflict(6, &fixture.both(), Some(&v4)));
    assert_eq!(v4.version(), 4, "the floor stays at 4");
    assert_eq!(v4.active_device(device(2)), None);
    assert!(
        fixture
            .accept(7, &fixture.second_revoked(), Some(&v4))
            .is_ok()
    );
}

#[test]
fn an_equal_version_fork_that_revokes_a_key_is_learned() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let fork = fixture.alice.device_list(6, &fixture.second_revoked());
    let after = learned(learn(&fixture, &fork, &v6));
    assert_eq!(after.version(), 6);
    assert_eq!(after.devices().revoked(), vec![public(&fixture.second)]);
    assert_eq!(after.active_device(device(2)), None);
    assert!(after.active_device(device(1)).is_some());
}

#[test]
fn an_unknown_key_the_stale_list_revokes_is_added_as_revoked_and_cannot_come_back() {
    let fixture = Fixture::new();
    let k = third();
    let v6 = fixture
        .accept(6, &set_of(&[(1, &fixture.first)]), None)
        .expect("v6 never listed K");
    let mut with_k = set_of(&[(1, &fixture.first), (3, &k)]);
    with_k.revoke(&public(&k)).expect("revoked");
    let v4 = fixture.alice.device_list(4, &with_k);
    let after = learned(learn(&fixture, &v4, &v6));
    assert_eq!(
        after.devices().status(&public(&k)),
        Some(DeviceStatus::Revoked(device(3)))
    );
    let lists_k = set_of(&[(1, &fixture.first), (3, &k)]);
    assert!(fixture.is_conflict(8, &lists_k, Some(&after)));
}

#[test]
fn an_unknown_key_tombstone_under_an_id_an_active_key_holds_leaves_the_holder_alone() {
    let fixture = Fixture::new();
    let x = third();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let mut stale = set_of(&[(2, &x)]);
    stale.revoke(&public(&x)).expect("revoked");
    let after = learned(learn(&fixture, &fixture.alice.device_list(4, &stale), &v6));
    assert_eq!(
        after.active_device(device(2)).expect("active").key(),
        &public(&fixture.second)
    );
    assert_eq!(
        after.devices().status(&public(&x)),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(after.no_longer_active(&v6), Vec::new());
}

// Only the tombstones are taken.

#[test]
fn a_stale_list_adds_no_listed_key_and_takes_no_id_for_a_key_the_join_holds() {
    let fixture = Fixture::new();
    let added = third();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    // The stale list revokes K under another id, adds a device, and lists
    // device 1's key under another id.
    let mut stale = set_of(&[(5, &fixture.first), (3, &added), (7, &fixture.second)]);
    stale.revoke(&public(&fixture.second)).expect("revoked");
    let after = learned(learn(&fixture, &fixture.alice.device_list(4, &stale), &v6));
    assert_eq!(after.devices().status(&public(&added)), None);
    assert_eq!(
        after.devices().status(&public(&fixture.first)),
        Some(DeviceStatus::Active(device(1))),
        "the id of a listed key is the join's"
    );
    assert_eq!(
        after.devices().status(&public(&fixture.second)),
        Some(DeviceStatus::Revoked(device(2))),
        "the id of the tombstoned key is the join's"
    );
    assert_eq!(after.devices().revoked(), vec![public(&fixture.second)]);
}

#[test]
fn a_stale_tombstone_that_also_lowers_the_id_is_still_learned() {
    // The shared lookup (`HeldStates::novelty`) has a lower-id outcome for
    // the observed set of ADR 0027; a revocation of a key held as listed must
    // still be reported as a revocation when its entry also gives a smaller
    // id, or the stale step would lose the tombstone.
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let mut stale = set_of(&[(3, &fixture.first), (1, &fixture.second)]);
    stale.revoke(&public(&fixture.second)).expect("revoked");
    let after = learned(learn(&fixture, &fixture.alice.device_list(4, &stale), &v6));
    assert_eq!(
        after.devices().status(&public(&fixture.second)),
        Some(DeviceStatus::Revoked(device(2))),
        "learned, under the join's id"
    );
    assert_eq!(
        after.devices().status(&public(&fixture.first)),
        Some(DeviceStatus::Active(device(1)))
    );
}

#[test]
fn a_stale_list_that_lists_a_revoked_key_as_active_and_revokes_nothing_new_is_nothing_new() {
    // STALE, not CONFLICT, and no signature work: the signature is corrupted.
    let fixture = Fixture::new();
    let v6 = fixture
        .accept(6, &fixture.second_revoked(), None)
        .expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.both());
    for bytes in [
        stale.clone(),
        corrupt_classical(&stale),
        corrupt_post_quantum(&stale),
    ] {
        assert_eq!(learn(&fixture, &bytes, &v6), Ok(StaleOutcome::NothingNew));
    }
}

#[test]
fn a_stale_list_with_no_new_tombstone_is_nothing_new_whatever_its_signatures() {
    let fixture = Fixture::new();
    let v6 = fixture
        .accept(6, &fixture.second_revoked(), None)
        .expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    for bytes in [
        stale.clone(),
        corrupt_classical(&stale),
        corrupt_post_quantum(&stale),
        signed_under_another_domain(&stale),
    ] {
        assert_eq!(learn(&fixture, &bytes, &v6), Ok(StaleOutcome::NothingNew));
    }
}

#[test]
fn a_stale_list_with_a_new_tombstone_and_a_bad_signature_is_invalid_and_teaches_nothing() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    for (name, bytes) in [
        ("XEdDSA", corrupt_classical(&stale)),
        ("ML-DSA-87", corrupt_post_quantum(&stale)),
    ] {
        assert_eq!(
            learn(&fixture, &bytes, &v6),
            Err(RecordError::InvalidSignature),
            "{name}"
        );
    }
    // The join was not touched: the genuine list still teaches the tombstone.
    learned(learn(&fixture, &stale, &v6));
}

#[test]
fn a_stale_list_signed_under_another_signing_domain_teaches_nothing() {
    // The format ratchet (ADR 0014 section 2.9, PS-261) is the node's floor
    // row; here the only domain is `.v1`, so the same fields signed by the
    // same account under another domain do not verify.
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    assert_eq!(
        learn(&fixture, &signed_under_another_domain(&stale), &v6),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn a_list_newer_than_the_floor_is_not_stale_and_is_not_looked_at() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let newer = fixture.alice.device_list(7, &fixture.second_revoked());
    for bytes in [newer.clone(), corrupt_classical(&newer)] {
        assert_eq!(learn(&fixture, &bytes, &v6), Ok(StaleOutcome::NotStale));
    }
}

#[test]
fn a_list_of_another_account_or_a_join_of_another_account_is_refused() {
    let fixture = Fixture::new();
    let bob = TestAccount::of(SEED_V2);
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let bobs_list = bob.device_list(4, &fixture.second_revoked());
    assert_eq!(
        learn(&fixture, &bobs_list, &v6),
        Err(RecordError::WrongAccount)
    );
    let bobs_join = accepted(DeviceListJoin::accept(
        &bob.device_list(6, &fixture.both()),
        &bob.keys(),
        None,
    ))
    .expect("bob");
    let alices_list = fixture.alice.device_list(4, &fixture.second_revoked());
    assert_eq!(
        learn(&fixture, &alices_list, &bobs_join),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn bytes_that_are_not_a_canonical_device_list_are_refused_before_anything_else() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    for (name, bytes) in [
        ("empty", Vec::new()),
        ("truncated", stale[..stale.len() - 1].to_vec()),
        ("trailing byte", [stale.as_slice(), &[0]].concat()),
    ] {
        assert!(
            matches!(learn(&fixture, &bytes, &v6), Err(RecordError::Encoding(_))),
            "{name}"
        );
    }
}

#[test]
fn a_stale_list_with_a_non_canonical_key_is_refused_before_the_tombstone_test_and_the_signatures() {
    // The join already holds this list's tombstone, so the cheap path would
    // answer `NothingNew`; the key form is checked first (ADR 0014 section 2.4
    // step 1), whatever the signatures.
    let fixture = Fixture::new();
    let v6 = fixture
        .accept(6, &fixture.second_revoked(), None)
        .expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    assert_eq!(learn(&fixture, &stale, &v6), Ok(StaleOutcome::NothingNew));
    let malformed = with_non_canonical_listed_key(&corrupt_classical(&stale));
    assert_eq!(
        learn(&fixture, &malformed, &v6),
        Err(RecordError::InvalidKey)
    );
}

// Replay, restart and concurrency.

#[test]
fn a_replay_of_a_learned_list_is_nothing_new_and_survives_a_restart() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    let after = learned(learn(&fixture, &stale, &v6));
    let restarted =
        DeviceListJoin::from_bytes(&after.to_bytes(), fixture.alice.keys().account_id())
            .expect("the stored join reads back");
    assert_eq!(restarted, after);
    for join in [&after, &restarted] {
        // The corrupted copy proves the replay costs no signature check.
        for bytes in [stale.clone(), corrupt_post_quantum(&stale)] {
            assert_eq!(learn(&fixture, &bytes, join), Ok(StaleOutcome::NothingNew));
        }
        assert_eq!(join.devices().revoked(), vec![public(&fixture.second)]);
        assert_eq!(join.active_device(device(2)), None);
    }
}

#[test]
fn two_stale_lists_with_the_same_tombstone_apply_it_once() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let first_list = fixture.alice.device_list(4, &fixture.second_revoked());
    let second_list = fixture.alice.device_list(3, &fixture.second_revoked());
    // Both read the same join, as two concurrent requests would.
    let by_first = learned(learn(&fixture, &first_list, &v6));
    let by_second = learned(learn(&fixture, &second_list, &v6));
    assert_eq!(
        by_first, by_second,
        "the result does not depend on the list"
    );
    // The transaction re-reads the join: the loser finds nothing new.
    assert_eq!(
        learn(&fixture, &second_list, &by_first),
        Ok(StaleOutcome::NothingNew)
    );
    assert_eq!(by_first.devices().revoked().len(), 1);
}

// The 1 024-entry cap (ADR 0014 section 2.4 point 6, ADR 0011 section 2.6, merge list, point 5).

/// A join of `entries` entries: revoked keys under id 1, then devices 1 and 2
/// listed. Returns the join and the listed keys.
fn join_with(fixture: &Fixture, entries: usize) -> (DeviceListJoin, DeviceAuthKey, DeviceAuthKey) {
    let mut set = DeviceSet::new();
    for _ in 0..entries - 2 {
        let key = third();
        set.add(device(1), public(&key)).expect("added");
        set.revoke(&public(&key)).expect("revoked");
    }
    let (listed_a, listed_b) = (third(), third());
    set.add(device(1), public(&listed_a)).expect("added");
    set.add(device(2), public(&listed_b)).expect("added");
    assert_eq!(set.entries().len(), entries);
    let join = fixture.accept(6, &set, None).expect("the join at the cap");
    (join, listed_a, listed_b)
}

fn revoked_only(keys: &[&DeviceAuthKey]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for key in keys {
        set.add(device(3), public(key)).expect("added");
        set.revoke(&public(key)).expect("revoked");
    }
    set
}

#[test]
fn at_the_cap_an_unknown_key_tombstone_is_nothing_new_and_a_known_key_tombstone_is_learned() {
    let fixture = Fixture::new();
    let (join, listed, _) = join_with(&fixture, MAX_DEVICE_ENTRIES);
    let unknown = third();
    let stale = fixture.alice.device_list(4, &revoked_only(&[&unknown]));
    for bytes in [stale.clone(), corrupt_classical(&stale)] {
        assert_eq!(learn(&fixture, &bytes, &join), Ok(StaleOutcome::NothingNew));
    }
    // A known listed key still gets its tombstone: it changes an entry.
    let mut known = DeviceSet::new();
    known.add(device(1), public(&listed)).expect("added");
    known.revoke(&public(&listed)).expect("revoked");
    let after = learned(learn(
        &fixture,
        &fixture.alice.device_list(4, &known),
        &join,
    ));
    assert_eq!(after.devices().entries().len(), MAX_DEVICE_ENTRIES);
    assert_eq!(
        after.devices().status(&public(&listed)),
        Some(DeviceStatus::Revoked(device(1)))
    );
}

#[test]
fn with_room_for_one_key_only_the_first_unknown_tombstone_in_key_order_is_added() {
    let fixture = Fixture::new();
    let (join, _, _) = join_with(&fixture, MAX_DEVICE_ENTRIES - 1);
    let mut pair = [third(), third()];
    pair.sort_by_key(|key| public(key).serialize());
    let stale = fixture
        .alice
        .device_list(4, &revoked_only(&[&pair[0], &pair[1]]));
    let after = learned(learn(&fixture, &stale, &join));
    assert_eq!(after.devices().entries().len(), MAX_DEVICE_ENTRIES);
    assert_eq!(
        after.devices().status(&public(&pair[0])),
        Some(DeviceStatus::Revoked(device(3)))
    );
    assert_eq!(after.devices().status(&public(&pair[1])), None);
    // The dropped tombstone is not new: the replay is signature-free.
    assert_eq!(
        learn(&fixture, &corrupt_classical(&stale), &after),
        Ok(StaleOutcome::NothingNew)
    );
}

// Signature work counted (ADR 0014 section 2.4, step 4: "none means `STALE` with
// no signature work; otherwise steps 5 and 6 run for those tombstones only").

#[test]
fn a_stale_list_with_nothing_new_does_no_signature_work() {
    let fixture = Fixture::new();
    let v6 = fixture
        .accept(6, &fixture.second_revoked(), None)
        .expect("v6");
    let lists_revoked_key = fixture.alice.device_list(4, &fixture.both());
    let same_tombstones = fixture.alice.device_list(4, &fixture.second_revoked());
    for bytes in [lists_revoked_key, same_tombstones] {
        verification_count::take();
        assert_eq!(learn(&fixture, &bytes, &v6), Ok(StaleOutcome::NothingNew));
        assert_eq!(verification_count::take(), NONE);
    }
}

#[test]
fn a_list_above_the_floor_does_no_signature_work_in_the_stale_step() {
    let fixture = Fixture::new();
    let v4 = fixture.accept(4, &fixture.both(), None).expect("v4");
    let newer = fixture.alice.device_list(6, &fixture.second_revoked());
    verification_count::take();
    assert_eq!(learn(&fixture, &newer, &v4), Ok(StaleOutcome::NotStale));
    assert_eq!(verification_count::take(), NONE);
}

#[test]
fn a_stale_list_that_teaches_is_verified_exactly_once() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    verification_count::take();
    let after = learned(learn(&fixture, &stale, &v6));
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(after.devices().revoked(), vec![public(&fixture.second)]);
}

#[test]
fn a_stale_list_that_would_teach_stops_at_the_classical_check_when_it_fails() {
    let fixture = Fixture::new();
    let v6 = fixture.accept(6, &fixture.both(), None).expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.second_revoked());
    verification_count::take();
    assert_eq!(
        learn(&fixture, &corrupt_classical(&stale), &v6),
        Err(RecordError::InvalidSignature)
    );
    let counts = verification_count::take();
    assert_eq!((counts.classical, counts.post_quantum), (1, 0));
}

/// A planted bug: the stale step verifies the signature before it asks for
/// the new tombstones. Nothing changes in the answers, only in the work.
fn learn_verifying_first(
    bytes: &[u8],
    keys: &AccountKeys,
    current: &DeviceListJoin,
) -> Result<StaleOutcome, RecordError> {
    let signed = <DeviceList as RecordCodec>::decode(bytes)?;
    // The extra verification, at the same place the ADR forbids it.
    let _ = verify_decoded(&signed, keys, None, None);
    DeviceListJoin::learn_from_stale(bytes, keys, current)
}

#[test]
fn planted_bug_a_stale_step_that_verifies_before_looking_for_tombstones_fails_the_count() {
    let fixture = Fixture::new();
    let v6 = fixture
        .accept(6, &fixture.second_revoked(), None)
        .expect("v6");
    let stale = fixture.alice.device_list(4, &fixture.both());
    let planted: Learner = learn_verifying_first;
    verification_count::take();
    assert_eq!(
        planted(&stale, &fixture.alice.keys(), &v6),
        Ok(StaleOutcome::NothingNew),
        "the answer is the same, so only the count can tell"
    );
    assert_eq!(
        verification_count::take(),
        ONE_DUAL_VERIFY,
        "the count sees the extra signature work"
    );
}
