// SPDX-License-Identifier: AGPL-3.0-only
//! Properties of the `DeviceList` merge (spec §3.1; card PS-020 criterion 2
//! and decision Q3): additions and revocations are unioned, a revocation
//! always wins, revocations are per device key, a device id is reused once its
//! holder is revoked, and no sequence of merges brings a revoked key back,
//! under any id. The keys are real canonical device keys; the merge itself
//! does no cryptography. The last property (ADR 0011 section 2.6, merge list, point 6,
//! card PS-347) signs its lists with real `XEdDSA` and ML-DSA-87 keys, because
//! it runs the contact's and the node's steps, which verify them.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use proptest::prelude::*;
use proptest::test_runner::Config;

/// Few ids, so the generated sets reuse and collide on ids often.
const MAX_TEST_DEVICE_ID: u8 = 4;
/// Enough keys for several generations of devices per id.
const KEY_POOL_SIZE: usize = 8;

/// Real device keys, made once for the whole run.
fn key_pool() -> &'static [DeviceAuthPublicKey] {
    static POOL: OnceLock<Vec<DeviceAuthPublicKey>> = OnceLock::new();
    POOL.get_or_init(|| {
        (0..KEY_POOL_SIZE)
            .map(|_| {
                DeviceAuthKey::generate_for_tests()
                    .expect("key")
                    .public_key()
                    .expect("public")
            })
            .collect()
    })
}

fn key(index: usize) -> DeviceAuthPublicKey {
    key_pool()[index]
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid id")
}

/// One step a device makes on its own view: add a pool key under an id, or
/// revoke a pool key. Refused steps (a known key, a held id, an unknown key)
/// change nothing, as `DeviceSet` does.
#[derive(Debug, Clone)]
enum Operation {
    Add(u8, usize),
    Revoke(usize),
}

fn operation() -> impl Strategy<Value = Operation> {
    prop_oneof![
        (1..=MAX_TEST_DEVICE_ID, 0..KEY_POOL_SIZE).prop_map(|(id, key)| Operation::Add(id, key)),
        (0..KEY_POOL_SIZE).prop_map(Operation::Revoke),
    ]
}

fn apply(set: &mut DeviceSet, operation: &Operation) {
    match operation {
        Operation::Add(id, index) => {
            let _refused_if_known_or_held = set.add(device(*id), key(*index));
        }
        Operation::Revoke(index) => {
            let _refused_if_unknown = set.revoke(&key(*index));
        }
    }
}

/// A device's view, built by its own operations.
fn device_set() -> impl Strategy<Value = DeviceSet> {
    prop::collection::vec(operation(), 0..14).prop_map(|operations| {
        let mut set = DeviceSet::new();
        for operation in &operations {
            apply(&mut set, operation);
        }
        set
    })
}

fn revoked_keys(set: &DeviceSet) -> BTreeSet<[u8; 33]> {
    set.revoked()
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect()
}

fn active_keys(set: &DeviceSet) -> BTreeSet<[u8; 33]> {
    set.active()
        .iter()
        .map(|(_, key)| key.serialize())
        .collect()
}

proptest! {
    #![proptest_config(Config {
        failure_persistence: None,
        ..Config::default()
    })]

    /// The criterion: whatever the order and grouping of merges, every key
    /// revoked in any input is revoked in the result and active under no id.
    #[test]
    fn no_merge_revives_a_revoked_device(
        sets in prop::collection::vec(device_set(), 1..6),
        order in prop::collection::vec(any::<prop::sample::Index>(), 0..12),
    ) {
        let revoked_somewhere: BTreeSet<[u8; 33]> = sets.iter().flat_map(revoked_keys).collect();
        let mut merged = sets[0].clone();
        for index in &order {
            merged = index.get(&sets).merge(&merged).expect("under the cap");
        }
        for set in &sets {
            merged = merged.merge(set).expect("under the cap");
        }
        prop_assert_eq!(revoked_keys(&merged), revoked_somewhere.clone());
        prop_assert!(active_keys(&merged).is_disjoint(&revoked_somewhere));
    }

    /// Additions are unioned: a key listed in some input and revoked in none
    /// is still listed in the result, active or standby, never lost.
    #[test]
    fn every_addition_that_no_input_revoked_survives(first in device_set(), second in device_set()) {
        let merged = first.merge(&second).expect("under the cap");
        for candidate in key_pool() {
            let statuses = [first.status(candidate), second.status(candidate)];
            let revoked = statuses.iter().any(|status| matches!(status, Some(DeviceStatus::Revoked(_))));
            let listed = statuses.iter().any(Option::is_some);
            match merged.status(candidate) {
                None => prop_assert!(!listed),
                Some(DeviceStatus::Revoked(_)) => prop_assert!(revoked),
                Some(DeviceStatus::Active(_) | DeviceStatus::Standby(_)) => {
                    prop_assert!(listed && !revoked);
                }
            }
        }
        // At most one active key per id, and every active key is listed.
        let active = merged.active();
        let ids: BTreeSet<DeviceId> = active.iter().map(|(id, _)| *id).collect();
        prop_assert_eq!(ids.len(), active.len());
        for (id, active_key) in &active {
            prop_assert_eq!(merged.status(active_key), Some(DeviceStatus::Active(*id)));
        }
    }

    /// Concurrent merges converge, whatever order the lists arrive in.
    #[test]
    fn the_merge_is_commutative_associative_and_idempotent(
        first in device_set(),
        second in device_set(),
        third in device_set(),
    ) {
            let join = |a: &DeviceSet, b: &DeviceSet| a.merge(b).expect("under the cap");
        prop_assert_eq!(join(&first, &second), join(&second, &first));
        prop_assert_eq!(
            join(&join(&first, &second), &third),
            join(&first, &join(&second, &third))
        );
        prop_assert_eq!(join(&first, &first), first.clone());
        prop_assert_eq!(join(&first, &DeviceSet::new()), first);
    }

    /// Q3: an id whose holder is revoked can be given to a new key, and the
    /// new key holds it in every merge with any view that saw the old holder.
    #[test]
    fn a_device_id_is_reused_after_its_holder_is_revoked(
        other in device_set(),
        id in 1..=MAX_TEST_DEVICE_ID,
    ) {
        let (old, new) = (key(0), key(1));
        let mut set = DeviceSet::new();
        set.add(device(id), old).expect("free id");
        prop_assert_eq!(set.add(device(id), new), Err(RecordError::DeviceIdTaken(id)));
        set.revoke(&old).expect("listed");
        set.add(device(id), new).expect("the id is free again");
        prop_assert_eq!(set.active_key(device(id)), Some(new));
        prop_assert_eq!(set.status(&old), Some(DeviceStatus::Revoked(device(id))));
        // Merged with any view, the old holder stays revoked; the new one is
        // listed (active, or standby if the other view revoked it or a larger
        // key claims the id too).
        let merged = set.merge(&other).expect("under the cap");
        prop_assert!(matches!(merged.status(&old), Some(DeviceStatus::Revoked(_))));
        prop_assert!(merged.status(&new).is_some());
        prop_assert!(merged.active_key(device(id)) != Some(old));
    }

    /// Q3: a revoked key never comes back, under its id or any other, in the
    /// view that revoked it or after any merge.
    #[test]
    fn a_revoked_key_cannot_come_back_under_a_new_id(
        other in device_set(),
        first_id in 1..=MAX_TEST_DEVICE_ID,
        second_id in 1..=MAX_TEST_DEVICE_ID,
    ) {
        let revoked = key(2);
        let mut set = DeviceSet::new();
        set.add(device(first_id), revoked).expect("free id");
        set.revoke(&revoked).expect("listed");
        prop_assert_eq!(set.add(device(second_id), revoked), Err(RecordError::DeviceKeyKnown));
        let merged = other.merge(&set).expect("under the cap");
        prop_assert!(matches!(merged.status(&revoked), Some(DeviceStatus::Revoked(_))));
        prop_assert!(merged.active().iter().all(|(_, active)| *active != revoked));
    }
}

/// The contact's step for one received list (ADR 0011 section 2.6, merge list, point 6.1):
/// above the held version `verify` joins it, otherwise the stale step teaches
/// its tombstones.
fn contact_receives(
    bytes: &[u8],
    version: u64,
    keys: &AccountKeys,
    held: Option<VerifiedDeviceList>,
) -> VerifiedDeviceList {
    let Some(held) = held else {
        return VerifiedDeviceList::verify(bytes, keys, None).expect("first list verifies");
    };
    if version > held.version() {
        return VerifiedDeviceList::verify(bytes, keys, Some(&held)).expect("newer list verifies");
    }
    match VerifiedDeviceList::learn_from_stale(bytes, keys, &held).expect("genuine list") {
        StaleListOutcome::Learned(learned) => learned,
        StaleListOutcome::NothingNew => held,
        StaleListOutcome::NotStale => panic!("a list at or below the held version is not newer"),
    }
}

/// The node's step for the same list (ADR 0014 section 2.4): the join after
/// it, a list refused as `CONFLICT` included.
fn node_receives(
    bytes: &[u8],
    version: u64,
    keys: &AccountKeys,
    current: Option<DeviceListJoin>,
) -> DeviceListJoin {
    let Some(current) = current else {
        return match DeviceListJoin::accept(bytes, keys, None).expect("first list accepted") {
            AcceptOutcome::Accepted(first) => first,
            other => panic!("the first list is accepted, got {other:?}"),
        };
    };
    if version > current.version() {
        return match DeviceListJoin::accept(bytes, keys, Some(&current)).expect("genuine list") {
            AcceptOutcome::Accepted(joined) | AcceptOutcome::ConflictLearned(joined) => joined,
            AcceptOutcome::Conflict => current,
        };
    }
    match DeviceListJoin::learn_from_stale(bytes, keys, &current).expect("genuine list") {
        StaleOutcome::Learned(learned) => learned,
        StaleOutcome::NothingNew => current,
        StaleOutcome::NotStale => panic!("a list at or below the floor is not newer"),
    }
}

proptest! {
    #![proptest_config(Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    })]

    /// ADR 0011 section 2.6, merge list, point 6, the client form of the order proptest of
    /// ADR 0014 section 5 F4: for any arrival order of genuinely signed lists
    /// of one account (forks, equal versions, revocations), after each step
    /// no key a received list revokes is active for the contact, and the
    /// contact's revoked set is the node's `DeviceListJoin` over the same
    /// lists (below the cap): both are the union of what the lists revoke.
    #[test]
    fn no_key_a_received_list_revokes_is_active_for_a_contact_in_any_arrival_order(
        lists in prop::collection::vec((1u64..=5, device_set()), 2..=4).prop_shuffle(),
    ) {
        let seed = pigeon_crypto::mothers::seed_a().expect("canonical test seed");
        let (identity, identity_pq) = (seed.identity().expect("identity"), seed.identity_pq().expect("pq identity"));
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let keys = signer.keys();
        let (mut contact, mut node) = (None, None);
        let mut revoked_by_received = BTreeSet::new();
        for (version, devices) in &lists {
            let bytes = signer.device_list(*version, devices).expect("signed");
            contact = Some(contact_receives(&bytes, *version, keys, contact.take()));
            node = Some(node_receives(&bytes, *version, keys, node.take()));
            revoked_by_received.extend(revoked_keys(devices));
            let (contact, node) = (contact.as_ref().expect("set"), node.as_ref().expect("set"));
            prop_assert!(active_keys(contact.devices()).is_disjoint(&revoked_by_received));
            prop_assert_eq!(revoked_keys(contact.devices()), revoked_by_received.clone());
            prop_assert_eq!(revoked_keys(node.devices()), revoked_by_received.clone());
        }
    }
}

/// Planted-bug control: a merge that let the newer view win (last writer
/// wins, the usual mistake) would revive a revoked key; this merge does not.
#[test]
fn a_last_writer_wins_merge_would_revive_a_device_and_this_merge_does_not() {
    let mut old_view = DeviceSet::new();
    old_view.add(device(1), key(0)).expect("free");
    let newer_view = old_view.clone();
    old_view.revoke(&key(0)).expect("listed");

    let last_writer_wins = newer_view.clone();
    assert_eq!(
        last_writer_wins.status(&key(0)),
        Some(DeviceStatus::Active(device(1)))
    );
    for merged in [newer_view.merge(&old_view), old_view.merge(&newer_view)] {
        let merged = merged.expect("under the cap");
        assert_eq!(
            merged.status(&key(0)),
            Some(DeviceStatus::Revoked(device(1)))
        );
        assert_eq!(merged.active_key(device(1)), None);
    }
}

/// Two devices linked concurrently under one id: the larger key holds the id,
/// the other is standby (not valid) until it relinks; neither is lost.
#[test]
fn two_keys_added_concurrently_under_one_id_leave_one_active_and_one_standby() {
    let (first, second) = (key(3), key(4));
    let (larger, smaller) = if first.serialize() > second.serialize() {
        (first, second)
    } else {
        (second, first)
    };
    let mut laptop = DeviceSet::new();
    laptop.add(device(2), first).expect("free");
    let mut phone = DeviceSet::new();
    phone.add(device(2), second).expect("free");
    let merged = laptop.merge(&phone).expect("under the cap");
    assert_eq!(merged.active_key(device(2)), Some(larger));
    assert_eq!(
        merged.status(&smaller),
        Some(DeviceStatus::Standby(device(2)))
    );
    // The standby device revokes itself; the larger key keeps the id.
    let mut after = merged.clone();
    after.revoke(&smaller).expect("listed");
    assert_eq!(after.active(), vec![(device(2), larger)]);
}

/// `DeviceSet::statuses` lists every key once, in ascending key order, with
/// exactly the status `status` gives: the standby and the revoked keys are in it
/// (a front end that lists the devices of the account holds no rule of its own).
/// The keys are chosen so that their byte order differs from their id order.
#[test]
fn statuses_lists_every_key_once_in_key_order_with_the_status_of_status() {
    assert_eq!(DeviceSet::new().statuses().len(), 0);
    let mut keys: Vec<DeviceAuthPublicKey> = (0..5).map(key).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    // Smaller keys under larger ids: id order is the reverse of key order.
    let [first, second, third, fourth, fifth] = [0, 1, 2, 3, 4].map(|index| keys[index]);
    let mut laptop = DeviceSet::new();
    laptop.add(device(9), first).expect("free");
    laptop.add(device(7), second).expect("free");
    laptop.add(device(5), third).expect("free");
    laptop.add(device(3), fifth).expect("free");
    laptop.revoke(&third).expect("listed");
    let mut phone = DeviceSet::new();
    phone.add(device(7), fourth).expect("free");
    // Two live keys under id 7 come only from a merge: `second` is standby.
    let merged = laptop.merge(&phone).expect("under the cap");

    let statuses = merged.statuses();

    assert_eq!(
        statuses.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
        keys,
        "every listed key once, ascending by key bytes"
    );
    for (key, status) in &statuses {
        assert_eq!(Some(*status), merged.status(key));
    }
    let has = |wanted: fn(&DeviceStatus) -> bool| statuses.iter().any(|(_, status)| wanted(status));
    assert!(has(|status| matches!(status, DeviceStatus::Active(_))));
    assert!(has(|status| matches!(status, DeviceStatus::Standby(_))));
    assert!(has(|status| matches!(status, DeviceStatus::Revoked(_))));
    assert_eq!(statuses[1].1, DeviceStatus::Standby(device(7)));
}

#[test]
fn revoking_an_unknown_key_is_refused() {
    assert_eq!(
        DeviceSet::new().revoke(&key(5)),
        Err(RecordError::UnknownDevice)
    );
}

/// Security-lead finding on PS-020 (LOW): the cap is enforced. At
/// `MAX_DEVICE_ENTRIES` entries no key can be added and a merge whose union
/// passes the cap is refused, but a revocation still works: it changes an
/// entry and adds none, so it can always be signed and published.
#[test]
fn at_the_cap_adding_and_an_oversized_merge_are_refused_and_revoking_still_works() {
    let keys: Vec<DeviceAuthPublicKey> = (0..=MAX_DEVICE_ENTRIES)
        .map(|_| {
            DeviceAuthKey::generate_for_tests()
                .expect("key")
                .public_key()
                .expect("public")
        })
        .collect();
    let mut full = DeviceSet::new();
    for key in &keys[..MAX_DEVICE_ENTRIES] {
        // One device at a time under id 1: each revoked before the next.
        full.add(device(1), *key).expect("under the cap");
        full.revoke(key).expect("listed");
    }
    assert_eq!(full.revoked().len(), MAX_DEVICE_ENTRIES);
    let spare = keys[MAX_DEVICE_ENTRIES];
    assert_eq!(full.add(device(2), spare), Err(RecordError::DeviceListFull));

    let mut other = DeviceSet::new();
    other.add(device(2), spare).expect("free");
    assert_eq!(full.merge(&other), Err(RecordError::DeviceListFull));
    assert_eq!(other.merge(&full), Err(RecordError::DeviceListFull));

    // A full list that still has an active device can revoke it.
    let mut almost = DeviceSet::new();
    for key in &keys[..MAX_DEVICE_ENTRIES - 1] {
        almost.add(device(1), *key).expect("under the cap");
        almost.revoke(key).expect("listed");
    }
    almost.add(device(3), spare).expect("the last free entry");
    assert_eq!(
        almost.add(device(4), key(0)),
        Err(RecordError::DeviceListFull)
    );
    almost.revoke(&spare).expect("revoking at the cap works");
    assert_eq!(
        almost.status(&spare),
        Some(DeviceStatus::Revoked(device(3)))
    );
}
