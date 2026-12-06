// SPDX-License-Identifier: AGPL-3.0-only
//! The order proptest of ADR 0014 section 5, follow-up F4: for every order of
//! arrival of a generated set of signed `DeviceList`s of one account (forks,
//! revocations, equal versions, and the merge), after each step no key that a
//! received list revokes is active in the join, and with the merge in the
//! set the final join is the same for every order.
//!
//! A list is received when its signatures verify, whatever the node answers:
//! accepted, `STALE` or `CONFLICT` (ADR 0014 section 5 F4 and section 2.4.1).
//! The harness plays the node of section 2.5 step 4: a list above the floor
//! goes to `accept`, and a refusal as `CONFLICT` is processed like any other
//! list because it teaches its tombstones (`ConflictLearned`); a list at or
//! below the floor goes to `learn_from_stale`. Every generated list is
//! genuinely signed, so every one is received. Real keys and real dual
//! signatures; only the shape of the lists is generated.

use crate::identity_records::device_list::checkpoint::Checkpoint;
use proptest::prelude::*;
use proptest::test_runner::Config;

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::tests::Acceptor;
use super::*;
use crate::device_auth::DeviceAuthKey;
use crate::identity_records::device_list::DeviceStatus;
use crate::test_directory::{SEED_V1, TestAccount, public};

/// Device keys in play: few, so that lists overlap and fork often.
const KEY_COUNT: usize = 4;
/// Highest generated version, so that versions collide (equal-version forks).
const MAX_VERSION: u64 = 6;

type Learner = fn(&[u8], &AccountKeys, &DeviceListJoin) -> Result<StaleOutcome, RecordError>;

/// The node's two steps, so the planted-bug controls can swap either one.
#[derive(Clone, Copy)]
struct Steps {
    accept: Acceptor,
    learn_stale: Learner,
}

impl Steps {
    /// The code under test.
    const REAL: Self = Self {
        accept: DeviceListJoin::accept,
        learn_stale: DeviceListJoin::learn_from_stale,
    };
}

/// Where one key stands in a generated list.
#[derive(Clone, Copy, Debug)]
enum Place {
    Absent,
    Listed(u8),
    Revoked(u8),
}

/// The shape of one generated list: its version and the place of each key.
#[derive(Clone, Debug)]
struct ListShape {
    version: u64,
    places: [Place; KEY_COUNT],
}

fn place() -> impl Strategy<Value = Place> {
    prop_oneof![
        Just(Place::Absent),
        (1u8..=3).prop_map(Place::Listed),
        (1u8..=3).prop_map(Place::Revoked),
    ]
}

fn list_shape() -> impl Strategy<Value = ListShape> {
    (1..=MAX_VERSION, prop::array::uniform4(place()))
        .prop_map(|(version, places)| ListShape { version, places })
}

/// Two to five list shapes, and an order of arrival of those and the merge
/// (the last index).
fn arrival() -> impl Strategy<Value = (Vec<ListShape>, Vec<usize>)> {
    prop::collection::vec(list_shape(), 2..=5).prop_flat_map(|shapes| {
        let order = (0..=shapes.len()).collect::<Vec<_>>();
        (Just(shapes), Just(order).prop_shuffle())
    })
}

/// A list as the account signed it.
struct SignedList {
    version: u64,
    devices: DeviceSet,
    bytes: Vec<u8>,
}

fn device_set(keys: &[DeviceAuthKey], places: [Place; KEY_COUNT]) -> DeviceSet {
    let entries: Vec<DeviceEntry> = keys
        .iter()
        .zip(places)
        .filter_map(|(key, place)| {
            let (device_id, state) = match place {
                Place::Absent => return None,
                Place::Listed(device_id) => (device_id, DeviceState::Listed),
                Place::Revoked(device_id) => (device_id, DeviceState::Revoked),
            };
            Some(DeviceEntry {
                auth_public_key: public(key).serialize(),
                device_id,
                state,
                added_at: 1,
            })
        })
        .collect();
    DeviceSet::from_entries(&entries, Checkpoint::default()).expect("generated entries are valid")
}

/// The generated lists, signed, and the merge of all of them (the last one):
/// the union with revocations winning, one version above the highest.
fn signed_lists(
    alice: &TestAccount,
    keys: &[DeviceAuthKey],
    shapes: &[ListShape],
) -> Vec<SignedList> {
    let mut lists: Vec<SignedList> = shapes
        .iter()
        .map(|shape| {
            let devices = device_set(keys, shape.places);
            SignedList {
                version: shape.version,
                bytes: alice.device_list(shape.version, &devices),
                devices,
            }
        })
        .collect();
    let merged = lists
        .iter()
        .try_fold(DeviceSet::new(), |merged, list| merged.merge(&list.devices))
        .expect("under the cap");
    let version = lists.iter().map(|list| list.version).max().unwrap_or(0) + 1;
    lists.push(SignedList {
        version,
        bytes: alice.device_list(version, &merged),
        devices: merged,
    });
    lists
}

/// The keys `list` revokes are revoked in `join`: not active, not standby, held.
fn check_tombstones_hold(
    join: &DeviceListJoin,
    list: &SignedList,
    keys: &[DeviceAuthKey],
) -> Result<(), String> {
    for key in keys.iter().map(public) {
        let revoked_by_list = matches!(list.devices.status(&key), Some(DeviceStatus::Revoked(_)));
        let status = join.devices().status(&key);
        if revoked_by_list && !matches!(status, Some(DeviceStatus::Revoked(_))) {
            return Err(format!(
                "a key that list v{} revokes is {status:?} in the join",
                list.version
            ));
        }
    }
    Ok(())
}

/// The node's step for one received list: the join after it. A list refused
/// as `CONFLICT` is processed too, with the tombstones it taught.
fn deliver(
    alice: &TestAccount,
    steps: Steps,
    join: Option<&DeviceListJoin>,
    list: &SignedList,
) -> Result<DeviceListJoin, String> {
    let keys = alice.keys();
    let Some(current) = join else {
        return match (steps.accept)(&list.bytes, &keys, None) {
            Ok(AcceptOutcome::Accepted(first)) => Ok(first),
            other => Err(format!("first list not accepted: {other:?}")),
        };
    };
    if list.version > current.version() {
        return match (steps.accept)(&list.bytes, &keys, Some(current)) {
            Ok(AcceptOutcome::Accepted(joined) | AcceptOutcome::ConflictLearned(joined)) => {
                Ok(joined)
            }
            Ok(AcceptOutcome::Conflict) => Ok(current.clone()),
            Err(error) => Err(format!("a genuine higher list refused: {error}")),
        };
    }
    match (steps.learn_stale)(&list.bytes, &keys, current) {
        Ok(StaleOutcome::NothingNew) => Ok(current.clone()),
        Ok(StaleOutcome::Learned(learned)) => Ok(learned),
        Ok(StaleOutcome::NotStale) => Err("a stale list was called newer".to_owned()),
        Err(error) => Err(format!("a genuine stale list refused: {error}")),
    }
}

/// Delivers the lists in `order` (indexes into `lists`, the merge last) and
/// checks after each step that every received list's tombstones hold, that
/// the revoked set only grows and that the floor never falls. With `merge`
/// false the merge is left out. Returns the final join.
fn run(
    shapes: &[ListShape],
    order: &[usize],
    merge: bool,
    steps: Steps,
) -> Result<(Vec<SignedList>, Option<DeviceListJoin>), String> {
    let alice = TestAccount::of(SEED_V1);
    let keys: Vec<DeviceAuthKey> = (0..KEY_COUNT)
        .map(|_| DeviceAuthKey::generate_for_tests().expect("random"))
        .collect();
    let lists = signed_lists(&alice, &keys, shapes);
    let merge_index = lists.len() - 1;
    let mut join: Option<DeviceListJoin> = None;
    let mut received: Vec<&SignedList> = Vec::new();
    for &index in order.iter().filter(|&&index| merge || index != merge_index) {
        let list = &lists[index];
        let before = join.clone();
        let now = deliver(&alice, steps, join.as_ref(), list)?;
        received.push(list);
        for earlier in &received {
            check_tombstones_hold(&now, earlier, &keys)?;
        }
        join = Some(now.clone());
        if let Some(before) = before.as_ref() {
            if now.version() < before.version() {
                return Err("the floor fell".to_owned());
            }
            if !before
                .devices()
                .revoked()
                .iter()
                .all(|key| matches!(now.devices().status(key), Some(DeviceStatus::Revoked(_))))
            {
                return Err("a revoked key was forgotten".to_owned());
            }
        }
    }
    Ok((lists, join))
}

/// With the merge in the set, the final join is the merge alone, whatever the
/// order: every other list was folded in or found to have nothing new.
fn check_final_join_is_the_merge(
    lists: &[SignedList],
    join: Option<&DeviceListJoin>,
    alice: &TestAccount,
) -> Result<(), String> {
    let merge = lists.last().ok_or("no merge")?;
    let expected = match DeviceListJoin::accept(&merge.bytes, &alice.keys(), None) {
        Ok(AcceptOutcome::Accepted(expected)) => expected,
        other => return Err(format!("merge not accepted: {other:?}")),
    };
    match join {
        Some(join) if join.to_bytes() == expected.to_bytes() => Ok(()),
        _ => Err("the final join is not the merge's".to_owned()),
    }
}

fn config() -> Config {
    // No regression files in the source tree; the cost is real signatures.
    Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// F4, first half: in any order of arrival no key that a received list
    /// revokes is ever active (`CONFLICT` lists included), and the revoked
    /// set never shrinks.
    #[test]
    fn no_arrival_order_makes_a_revoked_key_active((shapes, order) in arrival()) {
        run(&shapes, &order, false, Steps::REAL)
            .map_err(TestCaseError::fail)?;
    }

    /// F4, second half: with the merge in the set, every order ends in the
    /// same join, the merge's.
    #[test]
    fn with_the_merge_every_arrival_order_ends_in_the_same_join((shapes, order) in arrival()) {
        let (lists, join) = run(&shapes, &order, true, Steps::REAL)
            .map_err(TestCaseError::fail)?;
        check_final_join_is_the_merge(&lists, join.as_ref(), &TestAccount::of(SEED_V1))
            .map_err(TestCaseError::fail)?;
    }
}

/// v4 lists the first key and revokes the second; v6 revokes the first and
/// lists the second (it never saw v4).
fn v4_and_v6() -> [ListShape; 2] {
    let v4 = ListShape {
        version: 4,
        places: [
            Place::Listed(1),
            Place::Revoked(2),
            Place::Absent,
            Place::Absent,
        ],
    };
    let v6 = ListShape {
        version: 6,
        places: [
            Place::Revoked(1),
            Place::Listed(2),
            Place::Absent,
            Place::Absent,
        ],
    };
    [v4, v6]
}

#[test]
fn planted_bug_a_node_that_forgets_stale_tombstones_fails_the_order_property() {
    // v6 lists the second key, v4 revokes it, v6 arrives first: a node whose stale list
    // answers STALE and teaches nothing.
    let shapes = v4_and_v6();
    let v6_then_v4_then_merge = [1, 0, 2];
    let forgetful_stale = Steps {
        learn_stale: |_, _, _| Ok(StaleOutcome::NothingNew),
        ..Steps::REAL
    };
    assert!(run(&shapes, &v6_then_v4_then_merge, false, forgetful_stale).is_err());
    assert!(run(&shapes, &v6_then_v4_then_merge, false, Steps::REAL).is_ok());
}

#[test]
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "planted shim: only `ConflictLearned` is changed and every other outcome passes through"
)]
fn planted_bug_a_node_that_refuses_a_revival_without_its_tombstones_fails_the_order_property() {
    // v4 first, then v6, which lists the second key (revoked by v4) and
    // revokes the first: a node whose CONFLICT teaches nothing, so the first key stays an
    // active writer.
    let shapes = v4_and_v6();
    let v4_then_v6_then_merge = [0, 1, 2];
    let forgetful_conflict = Steps {
        accept: |bytes, keys, current| {
            DeviceListJoin::accept(bytes, keys, current).map(|outcome| match outcome {
                AcceptOutcome::ConflictLearned(_) => AcceptOutcome::Conflict,
                other => other,
            })
        },
        ..Steps::REAL
    };
    assert!(run(&shapes, &v4_then_v6_then_merge, false, forgetful_conflict).is_err());
    assert!(run(&shapes, &v4_then_v6_then_merge, false, Steps::REAL).is_ok());
}
