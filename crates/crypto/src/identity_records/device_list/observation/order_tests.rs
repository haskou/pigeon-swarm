// SPDX-License-Identifier: AGPL-3.0-only
//! The order proptest of ADR 0027 section 2.1 (card C1): **below the cap**,
//! every arrival order of a generated set of signed own `DeviceList`s gives
//! the same observed-set bytes (ids, marks and the own key's id set included)
//! and, per key, the same raised facts: entered, removed, displaced, and for
//! the own key the ids under which it was displaced. The kinds that carry the
//! facts may differ by order (a key seen listed and then revoked raises
//! `DeviceAdded` and `SiblingRemoved`, the other order
//! `DeviceAddedAndRemoved`), and so may the id shown in a rule (c) notice for
//! a key the list lacks (display only, read from the observed set); neither
//! is compared.
//!
//! The profile is recovered from a baseline that revokes two keys larger than
//! the own key, so the baseline tombstone set T is not empty, and every
//! generated case holds one list for each rule, so (a), (b) and (c) fire in
//! every case: the own key under another id (b), a larger key that is not in
//! T under the listing id (a), and a list that lists the own key and does not
//! revoke a key of T (c). Device ids vary per list, the own key's included,
//! and versions collide. Real keys and real dual signatures.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::test_runner::Config;

use super::notice::OwnDeviceNoticeKind;
use super::observed_set::ObservedSet;
use super::tests::{Owner, Place, key_ordered};
use crate::device_auth::DeviceAuthPublicKey;

/// Keys besides the own key: two larger ones not in T, one smaller one, and
/// the two keys of T (larger, revoked in the baseline).
const KEY_COUNT: usize = 5;
/// The indexes of the larger keys that are not in T.
const LARGER: [usize; 2] = [0, 1];
/// The indexes of the keys of T.
const TOMBSTONES: [usize; 2] = [3, 4];
/// The listing id of the own key (its id in the baseline).
const LISTING_ID: u8 = 1;
/// Highest generated version, so versions collide (equal-version forks).
const MAX_VERSION: u64 = 5;
/// Highest generated device id, so ids collide and go up and down.
const MAX_ID: u8 = 4;

/// Where one key stands in a generated list.
#[derive(Clone, Copy, Debug)]
enum Spot {
    Absent,
    Listed(u8),
    Revoked(u8),
}

/// One generated list: its version, the own key's spot and the spot of every
/// other key.
#[derive(Clone, Debug)]
struct Shape {
    version: u64,
    own: Spot,
    spots: [Spot; KEY_COUNT],
}

fn spot() -> impl Strategy<Value = Spot> {
    prop_oneof![
        Just(Spot::Absent),
        (1..=MAX_ID).prop_map(Spot::Listed),
        (1..=MAX_ID).prop_map(Spot::Revoked),
    ]
}

fn spots() -> impl Strategy<Value = [Spot; KEY_COUNT]> {
    prop::array::uniform5(spot())
}

fn random_shape() -> impl Strategy<Value = Shape> {
    (1..=MAX_VERSION, spot(), spots()).prop_map(|(version, own, spots)| Shape {
        version,
        own,
        spots,
    })
}

/// A list where rule (b) fires: the own key under another id.
fn own_key_moved() -> impl Strategy<Value = Shape> {
    (
        1..=MAX_VERSION,
        (LISTING_ID + 1)..=MAX_ID,
        any::<bool>(),
        spots(),
    )
        .prop_map(|(version, device_id, revoked, spots)| Shape {
            version,
            own: if revoked {
                Spot::Revoked(device_id)
            } else {
                Spot::Listed(device_id)
            },
            spots,
        })
}

/// A list where rule (a) fires: a larger key not in T, not revoked, under
/// the listing id.
fn larger_key_under_the_listing_id() -> impl Strategy<Value = Shape> {
    (
        1..=MAX_VERSION,
        spot(),
        spots(),
        prop::sample::select(LARGER.to_vec()),
    )
        .prop_map(|(version, own, mut spots, larger)| {
            spots[larger] = Spot::Listed(LISTING_ID);
            Shape {
                version,
                own,
                spots,
            }
        })
}

/// A list where rule (c) fires: it lists the own key and does not revoke a
/// key of T (absent, or present and not revoked).
fn tombstone_dropped() -> impl Strategy<Value = Shape> {
    let kept_out = prop_oneof![Just(Spot::Absent), (1..=MAX_ID).prop_map(Spot::Listed)];
    (
        1..=MAX_VERSION,
        1..=MAX_ID,
        spots(),
        prop::sample::select(TOMBSTONES.to_vec()),
        kept_out,
    )
        .prop_map(|(version, own_id, mut spots, tombstone, kept_out)| {
            spots[tombstone] = kept_out;
            Shape {
                version,
                own: Spot::Listed(own_id),
                spots,
            }
        })
}

fn shapes() -> impl Strategy<Value = Vec<Shape>> {
    (
        own_key_moved(),
        larger_key_under_the_listing_id(),
        tombstone_dropped(),
        prop::collection::vec(random_shape(), 0..=1),
    )
        .prop_map(|(moved, larger, dropped, random)| {
            let mut shapes = vec![moved, larger, dropped];
            shapes.extend(random);
            shapes
        })
}

/// The keys in play: the own key and the others, ordered as [`KEY_COUNT`]
/// says.
struct Keys {
    owner: Owner,
    others: [DeviceAuthPublicKey; KEY_COUNT],
}

impl Keys {
    fn new() -> Self {
        let owner = Owner::new();
        let others = [
            key_ordered(&owner.own, true),
            key_ordered(&owner.own, true),
            key_ordered(&owner.own, false),
            key_ordered(&owner.own, true),
            key_ordered(&owner.own, true),
        ];
        Self { owner, others }
    }

    /// The recovered profile: the own key listed under the listing id, the
    /// keys of T revoked, nothing else.
    fn start(&self) -> ObservedSet {
        let mut places = vec![(LISTING_ID, self.owner.own, false)];
        places.extend(
            TOMBSTONES
                .iter()
                .map(|index| (2, self.others[*index], true)),
        );
        let start = self.owner.recovered(&places);
        assert_eq!(self.owner.anchor().baseline_tombstones().len(), 2);
        start
    }

    fn places(&self, shape: &Shape) -> Vec<Place> {
        let mut places = Vec::new();
        let keyed = std::iter::once((self.owner.own, shape.own))
            .chain(self.others.iter().copied().zip(shape.spots));
        for (key, spot) in keyed {
            match spot {
                Spot::Absent => {}
                Spot::Listed(device_id) => places.push((device_id, key, false)),
                Spot::Revoked(device_id) => places.push((device_id, key, true)),
            }
        }
        places
    }
}

/// The facts a key raised (ADR 0027 section 2.1).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Facts {
    entered: bool,
    removed: bool,
    displaced: bool,
}

/// The raised facts of one order: per key, and the own key's displaced ids.
#[derive(Default, PartialEq, Eq, Debug)]
struct Raised {
    per_key: BTreeMap<[u8; 33], Facts>,
    own_key_displaced_ids: BTreeSet<u8>,
}

/// The final set bytes and the raised facts, for one order.
fn run(keys: &Keys, start: &ObservedSet, lists: &[Vec<u8>], order: &[usize]) -> (Vec<u8>, Raised) {
    let mut observed = start.clone();
    let mut raised = Raised::default();
    for index in order {
        let transition = keys.owner.observe(&lists[*index], &observed);
        for notice in transition.notices() {
            let Some((device_id, key)) = notice.key() else {
                continue;
            };
            let facts = raised.per_key.entry(key.serialize()).or_default();
            match notice.kind() {
                OwnDeviceNoticeKind::DeviceAdded => facts.entered = true,
                OwnDeviceNoticeKind::DeviceAddedAndRemoved => {
                    facts.entered = true;
                    facts.removed = true;
                }
                OwnDeviceNoticeKind::SiblingRemoved | OwnDeviceNoticeKind::ThisDeviceRemoved => {
                    facts.removed = true;
                }
                OwnDeviceNoticeKind::ThisDeviceDisplaced if key == keys.owner.own => {
                    raised.own_key_displaced_ids.insert(device_id.get());
                }
                OwnDeviceNoticeKind::ThisDeviceDisplaced => facts.displaced = true,
                OwnDeviceNoticeKind::ObservationFull => {}
            }
        }
        observed = transition.observed().clone();
    }
    (observed.to_bytes(), raised)
}

/// Every permutation of `0..count`.
fn permutations(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for rest in permutations(count - 1) {
        for position in 0..=rest.len() {
            let mut order = rest.clone();
            order.insert(position, count - 1);
            all.push(order);
        }
    }
    all
}

/// Runs every order of `shapes` and checks the property, and that each rule
/// fired.
fn check_every_order(shapes: &[Shape]) -> Result<(), TestCaseError> {
    let keys = Keys::new();
    let start = keys.start();
    let lists: Vec<Vec<u8>> = shapes
        .iter()
        .map(|shape| keys.owner.list(shape.version, &keys.places(shape)))
        .collect();
    let orders = permutations(lists.len());
    let (first_bytes, first_raised) = run(&keys, &start, &lists, &orders[0]);
    let displaced = |index: usize| {
        first_raised
            .per_key
            .get(&keys.others[index].serialize())
            .is_some_and(|facts| facts.displaced)
    };
    prop_assert!(!first_raised.own_key_displaced_ids.is_empty(), "rule (b)");
    prop_assert!(LARGER.iter().any(|index| displaced(*index)), "rule (a)");
    prop_assert!(TOMBSTONES.iter().any(|index| displaced(*index)), "rule (c)");
    for order in &orders[1..] {
        let (bytes, raised) = run(&keys, &start, &lists, order);
        prop_assert_eq!(&bytes, &first_bytes, "order {:?}", order);
        prop_assert_eq!(&raised, &first_raised, "order {:?}", order);
    }
    Ok(())
}

fn config() -> Config {
    // No regression files in the source tree; the cost is real signatures.
    Config {
        cases: 32,
        failure_persistence: None,
        ..Config::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Below the cap, every arrival order gives the same observed-set bytes
    /// and, per key, the same raised facts, with every rule firing.
    #[test]
    fn below_the_cap_every_arrival_order_gives_the_same_observed_set_and_raised_facts(
        shapes in shapes()
    ) {
        check_every_order(&shapes)?;
    }
}
